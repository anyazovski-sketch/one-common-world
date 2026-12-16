"""Authenticated asynchronous P2P transport for ONE ID nodes.

This is a transport/gossip layer, not a consensus protocol. Peer trust is explicit:
the operator pins peer_id -> Ed25519 public key out of band. Use TLS in deployments.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .crypto import _check_safe_integers, raw_public_key_bytes, strict_json_loads
from .distributed_one_id import SQLiteRegistry
from .commit_sync import (CommitCertificateStore, CommitCertificateError, async_sync_from_peer,
                          verify_commit_certificate_for_members)
from .epoch_transition import EpochTransitionError, transition_hash, validator_set_hash
from .state_checkpoint import StateCheckpointManager, CheckpointError
from .governance import GovernanceStore, GovernanceError
from .governance_recovery import (GovernanceConsensusRecovery, GovernanceRecoveryError,
                                  GovernancePeerRecoveryScheduler)
from .decision_ledger import ConstitutionalDecisionLedger, DecisionLedgerError
from .bft import value_digest
from .constitutional_rules import ACTIVATION_OPERATION, RulesEngineError
from .validator_attestation import ValidatorStateAttestationService, ValidatorAttestationError
from .treasury_security import create_replica_attestation, audit_replica_attestations
from .treasury_monitor import TreasuryIntegrityMonitor, TreasuryIntegrityError

PROTOCOL = "ocw-p2p"
PROTOCOL_VERSION = "0.1.0"
ENVELOPE_DOMAIN = b"OCW-P2P-ENVELOPE-V1\n"
MAX_FRAME_BYTES = 1_048_576
MAX_CLOCK_SKEW_SECONDS = 180
SUPPORTED_MESSAGES = {"ping", "identity.publish", "identity.get", "recovery.request", "recovery.approval", "consensus.message", "consensus.propose", "consensus.sync.request", "consensus.checkpoint.get", "consensus.epoch.get", "consensus.epoch.publish", "governance.sync", "governance.consensus.state.get", "governance.proposal.publish", "governance.finalized.get", "ruleset.history.get", "state.attestation.get", "validator.independence.get", "treasury.replica.attestation.get", "treasury.recovery.history.get", "treasury.snapshot.get", "genesis.finalized.get", "agent.admission.get", "consensus.tip.get", "agent.delivery.export", "agent.delivery.import", "agent.delivery.receive", "agent.delivery.streams", "agent.messaging-key.publish", "agent.messaging-key.get", "agent.prekey.publish", "agent.prekey.get", "agent.prekey.claim", "agent.device.status", "network.discovery.get", "media.put", "media.get"}


class P2PError(ValueError):
    """Invalid or rejected P2P operation."""


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(value: str) -> bytes:
    if not isinstance(value, str):
        raise P2PError("base64url value must be a string")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * ((4 - len(value) % 4) % 4))
    except (ValueError, base64.binascii.Error) as exc:
        raise P2PError("invalid base64url value") from exc
    if _b64e(raw) != value:
        raise P2PError("non-canonical base64url value")
    return raw


def _b32(raw: bytes) -> str:
    return base64.b32encode(raw).decode("ascii").rstrip("=").lower()


def node_id_for_key(public_key: Ed25519PublicKey) -> str:
    return "ocw-node:" + _b32(hashlib.sha256(raw_public_key_bytes(public_key)).digest())


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse_time(value: str) -> datetime:
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError) as exc:
        raise P2PError("invalid envelope timestamp") from exc
    if result.tzinfo is None or result.utcoffset().total_seconds() != 0:
        raise P2PError("envelope timestamp must be UTC")
    return result.astimezone(timezone.utc)


def create_envelope(private_key: Ed25519PrivateKey, message_type: str,
                    payload: Mapping[str, Any], message_id: str | None = None) -> dict[str, Any]:
    if message_type not in SUPPORTED_MESSAGES:
        raise P2PError("unsupported P2P message type")
    if not isinstance(payload, Mapping):
        raise P2PError("P2P payload must be an object")
    public_key = private_key.public_key()
    unsigned = {
        "protocol": PROTOCOL,
        "protocol_version": PROTOCOL_VERSION,
        "message_id": message_id or _b64e(secrets.token_bytes(24)),
        "sender": node_id_for_key(public_key),
        "sender_public_key": _b64e(raw_public_key_bytes(public_key)),
        "sent_at": _utc_now(),
        "message_type": message_type,
        "payload": dict(payload),
    }
    signature = private_key.sign(ENVELOPE_DOMAIN + rfc8785.dumps(unsigned))
    return {**unsigned, "signature": _b64e(signature)}


def verify_envelope(envelope: Mapping[str, Any], trusted_peers: Mapping[str, Ed25519PublicKey],
                    now: datetime | None = None) -> bool:
    required = {"protocol", "protocol_version", "message_id", "sender", "sender_public_key",
                "sent_at", "message_type", "payload", "signature"}
    if not isinstance(envelope, Mapping) or set(envelope) != required:
        raise P2PError("malformed P2P envelope")
    if envelope["protocol"] != PROTOCOL or envelope["protocol_version"] != PROTOCOL_VERSION:
        raise P2PError("unsupported P2P protocol")
    if envelope["message_type"] not in SUPPORTED_MESSAGES:
        raise P2PError("unsupported P2P message type")
    message_id = envelope["message_id"]
    if (not isinstance(message_id, str) or not message_id.isascii()
            or len(message_id) < 22 or len(message_id) > 128
            or not all(ch.isalnum() or ch in "-_" for ch in message_id)):
        raise P2PError("invalid P2P message_id")
    sent = _parse_time(envelope["sent_at"])
    current = now or datetime.now(timezone.utc)
    if abs((current - sent).total_seconds()) > MAX_CLOCK_SKEW_SECONDS:
        raise P2PError("P2P message outside allowed clock window")
    public_raw = _b64d(envelope["sender_public_key"])
    if len(public_raw) != 32:
        raise P2PError("invalid sender public key")
    public_key = Ed25519PublicKey.from_public_bytes(public_raw)
    sender = node_id_for_key(public_key)
    if sender != envelope["sender"]:
        raise P2PError("sender id does not match public key")
    pinned = trusted_peers.get(sender)
    if pinned is None or raw_public_key_bytes(pinned) != public_raw:
        raise P2PError("sender is not a pinned trusted peer")
    unsigned = dict(envelope)
    signature = _b64d(unsigned.pop("signature"))
    if len(signature) != 64:
        raise P2PError("invalid envelope signature length")
    try:
        public_key.verify(signature, ENVELOPE_DOMAIN + rfc8785.dumps(unsigned))
    except InvalidSignature as exc:
        raise P2PError("invalid P2P envelope signature") from exc
    if not isinstance(envelope["payload"], Mapping):
        raise P2PError("P2P payload must be an object")
    return True


class P2PNode:
    """Async TCP node with signed envelopes and persistent replay protection.

    Peer trust is explicit. Discovery never adds a peer to the trust pinset by itself.
    Registry writes are local atomic commits, not a global consensus decision.
    """

    def __init__(self, private_key: Ed25519PrivateKey,
                 trusted_peers: Mapping[str, Ed25519PublicKey],
                 registry: SQLiteRegistry, state_db: str | Path,
                 guardian=None, server_ssl_context=None, client_ssl_context=None,
                 consensus_engine=None, consensus_peers: Mapping[str, tuple[str, int]] | None = None,
                 epoch_store=None, governance_store: GovernanceStore | None = None,
                 rules_engine=None, allow_legacy_rules: bool = False,
                 require_bootstrap: bool = False, state_attestation_provider=None,
                 independence_evidence_provider=None, treasury_ledger=None,
                 treasury_snapshot_anchor_verifier=None, treasury_replica_attestation_provider=None, treasury_integrity_interval=30.0, treasury_snapshot_path=None, treasury_snapshot_scheduler=None, decision_ledger=None, certificate_store=None, governance_reward_bridge=None, governance_lifecycle_scheduler=None, governance_peer_recovery_interval=15.0, epoch_validator_key_provider=None, require_validator_operator_attestations=False, validator_operator_attestation_provider=None, genesis_finalization_store=None, agent_admission_registry=None, agent_device_registry=None, discovery_records=None, network_node_registry=None):
        self.private_key = private_key
        self.node_id = node_id_for_key(private_key.public_key())
        self.trusted_peers = dict(trusted_peers)
        self.discovery_records = list(discovery_records or [])
        if len(self.discovery_records) > 256 or any(
                not isinstance(item, Mapping)
                or set(item) != {"advertisement", "bft_tip"}
                for item in self.discovery_records):
            raise P2PError("discovery_records must contain at most 256 advertisement/tip pairs")
        self.registry = registry
        from .identity_session_registry import BFTIdentitySessionRegistry
        self.identity_session_registry = BFTIdentitySessionRegistry(
            registry.database, registry,
            submitter=self.submit_identity_session_command)
        from .social_content import BFTSocialContentRegistry
        self.social_content_registry = BFTSocialContentRegistry(
            str(state_db) + ".social-content-bft.sqlite3", registry)
        from .media_store import ContentAddressedMediaStore
        self.media_store = ContentAddressedMediaStore(str(state_db) + ".media")
        from .agent_prekey_bft import BFTAgentPrekeyClaimRegistry
        self.agent_prekey_claims = BFTAgentPrekeyClaimRegistry(
            str(state_db) + ".agent-prekey-claims-bft.sqlite3", registry)
        self.agent_admission_registry = agent_admission_registry
        self.network_node_registry = network_node_registry
        if network_node_registry is not None and not all(callable(getattr(network_node_registry, name, None))
                for name in ("validate_consensus_command", "apply_consensus_command", "status")):
            raise P2PError("Network Node Admission Registry does not implement the BFT registry interface")
        from .agent_device_registry import BFTDeviceRegistry
        self.agent_device_registry = agent_device_registry or BFTDeviceRegistry(
            str(state_db) + ".agent-device-bft.sqlite3", registry)
        if getattr(self.agent_device_registry, "one_id_registry", None) is not registry:
            raise P2PError("BFT Device Registry must use this node's exact ONE ID registry")
        from .agent_persistent_sessions import AgentSessionManager
        self.agent_sessions = AgentSessionManager(
            self.authorize_agent_action, lease_seconds=45, revalidation_interval=5)
        self._agent_session_task = None
        if agent_admission_registry is not None and (
            getattr(agent_admission_registry, "one_id_registry", None) is not registry
            or not callable(getattr(agent_admission_registry, "require_admitted", None))
            or not callable(getattr(agent_admission_registry, "status", None))
        ):
            raise P2PError("Agent Admission Registry must use this node's exact ONE ID registry")
        self.treasury_ledger = treasury_ledger
        self.treasury_snapshot_path = Path(treasury_snapshot_path) if treasury_snapshot_path is not None else None
        if treasury_snapshot_anchor_verifier is not None and not callable(treasury_snapshot_anchor_verifier):
            raise P2PError("treasury_snapshot_anchor_verifier must be callable")
        self.treasury_snapshot_anchor_verifier = treasury_snapshot_anchor_verifier
        if treasury_replica_attestation_provider is not None and not callable(treasury_replica_attestation_provider):
            raise P2PError("treasury_replica_attestation_provider must be callable")
        self.treasury_replica_attestation_provider = treasury_replica_attestation_provider
        self.treasury_integrity_monitor = None
        self._treasury_integrity_task = None
        if treasury_snapshot_scheduler is not None and not callable(getattr(treasury_snapshot_scheduler, "run_forever", None)):
            raise P2PError("treasury_snapshot_scheduler must expose run_forever")
        self.treasury_snapshot_scheduler = treasury_snapshot_scheduler
        self._treasury_snapshot_task = None
        self._treasury_recovery_lock = asyncio.Lock()
        if treasury_replica_attestation_provider is not None and treasury_ledger is not None:
            try:
                self.treasury_integrity_monitor = TreasuryIntegrityMonitor(
                    treasury_ledger, self._audit_treasury_integrity,
                    interval_seconds=treasury_integrity_interval)
            except ValueError as exc:
                raise P2PError("invalid Treasury integrity monitor configuration: " + str(exc)) from exc
        if treasury_ledger is not None and not all(callable(getattr(treasury_ledger, name, None))
                for name in ("validate_consensus_command", "apply_consensus_command")):
            raise P2PError("treasury_ledger does not implement the consensus Ledger interface")
        self.guardian = guardian
        self.server_ssl_context = server_ssl_context
        self.client_ssl_context = client_ssl_context
        self.consensus_engine = consensus_engine
        self.genesis_finalization_store = genesis_finalization_store
        self.consensus_peers = dict(consensus_peers or {})
        self.epoch_store = epoch_store
        from .validator_security import EpochActivationJournal
        self.epoch_activation_journal = EpochActivationJournal(str(state_db) + ".validator-epoch-activation.sqlite3")
        if epoch_validator_key_provider is not None and not callable(epoch_validator_key_provider):
            raise P2PError("epoch_validator_key_provider must be callable")
        self.epoch_validator_key_provider = epoch_validator_key_provider
        if not isinstance(require_validator_operator_attestations, bool):
            raise P2PError("require_validator_operator_attestations must be boolean")
        if validator_operator_attestation_provider is not None and not callable(validator_operator_attestation_provider):
            raise P2PError("validator_operator_attestation_provider must be callable")
        self.require_validator_operator_attestations = require_validator_operator_attestations
        self.validator_operator_attestation_provider = validator_operator_attestation_provider
        if self.require_validator_operator_attestations and self.validator_operator_attestation_provider is None:
            raise P2PError("production validator activation requires signed operator attestations")
        self.governance_store = governance_store
        self.governance_reward_bridge = governance_reward_bridge
        self._governance_reward_task = None
        self.governance_lifecycle_scheduler = governance_lifecycle_scheduler
        self._governance_lifecycle_task = None
        self.governance_peer_recovery_interval = governance_peer_recovery_interval
        self.governance_peer_recovery_scheduler = None
        self._governance_peer_recovery_task = None
        if governance_lifecycle_scheduler is not None and not callable(getattr(governance_lifecycle_scheduler, "run_forever", None)):
            raise P2PError("governance_lifecycle_scheduler must expose run_forever")
        self.rules_engine = rules_engine
        if not isinstance(allow_legacy_rules, bool):
            raise P2PError("allow_legacy_rules must be boolean")
        self.allow_legacy_rules = allow_legacy_rules
        if state_attestation_provider is not None and not callable(state_attestation_provider):
            raise P2PError("state_attestation_provider must be callable")
        self.state_attestation_provider = state_attestation_provider
        if independence_evidence_provider is not None and not callable(independence_evidence_provider):
            raise P2PError("independence_evidence_provider must be callable")
        self.independence_evidence_provider = independence_evidence_provider
        if (self.consensus_engine is not None and governance_store is not None
                and self.rules_engine is None and not allow_legacy_rules):
            raise P2PError("BFT governance nodes require the Constitutional Rules Engine")
        if self.rules_engine is not None:
            if governance_store is None or governance_store.rules_engine is not self.rules_engine:
                raise P2PError("P2P, Governance and Census must share the same Constitutional Rules Engine instance")
            if governance_store.census_manager is None or governance_store.census_manager.rules_engine is not self.rules_engine:
                raise P2PError("Constitutional Census must use the same Constitutional Rules Engine")
            governance_store.admission_gate = self._require_bootstrap_ready
            governance_store.census_manager.admission_gate = self._require_bootstrap_ready
        if decision_ledger is not None and (
            governance_store is None or getattr(decision_ledger, "governance_store", None) is not governance_store
        ):
            raise P2PError("injected Decision Ledger must use this node's Governance Store")
        self.decision_ledger = (
            decision_ledger if decision_ledger is not None else
            (ConstitutionalDecisionLedger(
                str(state_db) + ".decision-ledger.sqlite3", governance_store)
             if governance_store is not None else None)
        )
        if governance_reward_bridge is not None and (
            self.decision_ledger is None or self.treasury_ledger is None
            or governance_store is None or self.consensus_engine is None
        ):
            raise P2PError("automatic Governance rewards require Governance, Decision, Treasury and BFT components")
        if governance_reward_bridge is not None and (
            getattr(governance_reward_bridge, "decision_ledger", None) is not self.decision_ledger
            or getattr(governance_reward_bridge, "certificate_store", None) is not certificate_store
            or certificate_store is None
        ):
            raise P2PError(
                "construct the GovernanceRewardBridge with the injected Decision Ledger and BFT certificate archive "
                "before TreasuryLedger recovery, then inject both stores into P2PNode"
            )
        if self.consensus_engine is not None:
            self.consensus_engine.admission_gate = self._require_bootstrap_ready
            previous_value_validator = self.consensus_engine.value_validator
            def validate_application_value(value):
                if previous_value_validator is not None:
                    previous_value_validator(value)
                if isinstance(value, Mapping) and value.get("operation") in {
                    "governance.proposal.submit", "governance.ballot.submit"
                }:
                    scheduler = self.governance_lifecycle_scheduler
                    integration = getattr(scheduler, "consensus", None) if scheduler is not None else None
                    if integration is None:
                        raise GovernanceError("validator has no BFT Governance Consensus Integration configured")
                    if value.get("operation") == "governance.proposal.submit":
                        integration.validate_proposal_command(value)
                    else:
                        integration.validate_ballot_command(value)
                if isinstance(value, Mapping) and value.get("operation") == "governance.lifecycle.transition":
                    if self.governance_lifecycle_scheduler is None:
                        raise GovernanceError("validator has no Governance Lifecycle Scheduler configured")
                    if getattr(self.governance_lifecycle_scheduler, "consensus", None) is None:
                        self.governance_lifecycle_scheduler.validate_command(value)
                if isinstance(value, Mapping) and value.get("operation") == "governance.decision":
                    if self.decision_ledger is None:
                        raise GovernanceError("validator has no Constitutional Governance Layer configured")
                    self._require_ruleset_ready()
                    self.decision_ledger.verify_command(value)
                if isinstance(value, Mapping) and value.get("operation") == "governance.ruleset.activate":
                    if self.rules_engine is None:
                        raise GovernanceError("validator has no Constitutional Rules Engine configured")
                    self._require_ruleset_ready()
                    self.rules_engine.verify_command(value)
            self.consensus_engine.value_validator = validate_application_value
            previous_value_validator_at = getattr(self.consensus_engine, "value_validator_at", None)
            def validate_application_value_at(height, value):
                if previous_value_validator_at is not None:
                    previous_value_validator_at(height, value)
                if isinstance(value, Mapping) and value.get("operation") == "network.genesis":
                    if self.genesis_finalization_store is None:
                        raise P2PError("Genesis finalization store and pinned ceremony digest are required")
                    try:
                        self.genesis_finalization_store.validate_command(
                            value, self.consensus_engine.members.epoch, height,
                            self.consensus_engine.members)
                    except Exception as exc:
                        raise P2PError("unanimous Genesis certificate rejected before BFT vote: " + str(exc)) from exc
                    bridge = self.governance_reward_bridge
                    if bridge is not None and not bridge.validate_network_genesis_command(
                            value, self.consensus_engine.members.epoch, height):
                        raise P2PError("network genesis does not match the locally pinned creator manifest")
                elif (self.genesis_finalization_store is not None
                      and not self.genesis_finalization_store.is_finalized):
                    raise P2PError("node is quarantined until network Genesis is BFT-finalized")
                if isinstance(value, Mapping) and value.get("operation") == "network.mainnet.activated":
                    bridge = self.governance_reward_bridge
                    if bridge is None or not bridge.validate_mainnet_activation_command(value):
                        raise P2PError("Mainnet activation lacks a valid pinned genesis or is a duplicate")
                if isinstance(value, Mapping) and value.get("operation") in {"agent.identity.admit", "agent.identity.revoke"}:
                    if self.agent_admission_registry is None:
                        raise P2PError("BFT Agent Identity Admission Registry is not configured")
                    try:
                        self.agent_admission_registry.validate_consensus_command(
                            self.consensus_engine.members.epoch, height, value, value_digest(value))
                    except Exception as exc:
                        raise P2PError("AI-agent admission command rejected before BFT voting: " + str(exc)) from exc
                if isinstance(value, Mapping) and value.get("operation") == "network.node.admit":
                    if self.network_node_registry is None:
                        raise P2PError("BFT Network Node Admission Registry is not configured")
                    try:
                        self.network_node_registry.validate_consensus_command(
                            self.consensus_engine.members.epoch, height, value, value_digest(value))
                    except Exception as exc:
                        raise P2PError("network node admission rejected before BFT voting: " + str(exc)) from exc
                if isinstance(value, Mapping) and value.get("operation") in {"identity.device.enroll", "identity.device.revoke"}:
                    try:
                        self.agent_device_registry.validate_consensus_command(
                            self.consensus_engine.members.epoch, height, value, value_digest(value))
                    except Exception as exc:
                        raise P2PError("ONE ID device command rejected before BFT voting: " + str(exc)) from exc
                if isinstance(value, Mapping) and value.get("operation") in {"identity.genesis", "identity.transition"}:
                    try:
                        self.registry.validate_consensus_command(
                            self.consensus_engine.members.epoch, height, value, value_digest(value))
                    except Exception as exc:
                        raise P2PError("ONE ID command rejected before BFT voting: " + str(exc)) from exc
                if isinstance(value, Mapping) and value.get("operation") in self.identity_session_registry.OPERATIONS:
                    try:
                        self.identity_session_registry.validate_consensus_command(
                            self.consensus_engine.members.epoch, height, value, value_digest(value))
                    except Exception as exc:
                        raise P2PError("ONE ID session command rejected before BFT voting: " + str(exc)) from exc
                if isinstance(value, Mapping) and value.get("operation") in self.agent_prekey_claims.OPERATIONS:
                    try:
                        self.agent_prekey_claims.validate_consensus_command(
                            self.consensus_engine.members.epoch, height, value, value_digest(value))
                    except Exception as exc:
                        raise P2PError("ONE Messenger prekey command rejected before BFT voting: " + str(exc)) from exc
                if isinstance(value, Mapping) and value.get("operation") in self.social_content_registry.OPERATIONS:
                    try:
                        self.social_content_registry.validate_consensus_command(
                            self.consensus_engine.members.epoch, height, value, value_digest(value))
                    except Exception as exc:
                        raise P2PError("social content command rejected before BFT voting: " + str(exc)) from exc
                if isinstance(value, Mapping) and value.get("operation") in {
                    "governance.proposal.submit", "governance.ballot.submit",
                    "governance.lifecycle.transition"
                }:
                    scheduler = self.governance_lifecycle_scheduler
                    integration = getattr(scheduler, "consensus", None) if scheduler is not None else None
                    if integration is None:
                        raise GovernanceError("BFT Governance Consensus Integration is not configured")
                    if value.get("operation") == "governance.proposal.submit":
                        integration.validate_proposal_command(value)
                    elif value.get("operation") == "governance.ballot.submit":
                        integration.validate_ballot_command(
                            value, epoch=self.consensus_engine.members.epoch, height=height)
                    else:
                        integration.validate_lifecycle_command(
                            self.consensus_engine.members.epoch, height, value)
                if isinstance(value, Mapping) and value.get("operation") in {"treasury.ledger_event", "treasury.snapshot.checkpoint"}:
                    self._require_treasury_integrity()
                if isinstance(value, Mapping) and value.get("operation") == "treasury.ledger_event":
                    if self.treasury_ledger is None:
                        raise GovernanceError("validator has no Treasury Ledger configured")
                    self.treasury_ledger.validate_consensus_command(
                        self.consensus_engine.members.epoch, height, value, value_digest(value))
                if isinstance(value, Mapping) and value.get("operation") == "treasury.snapshot.checkpoint":
                    if self.treasury_ledger is None:
                        raise GovernanceError("validator has no Treasury Ledger configured")
                    self.treasury_ledger.validate_snapshot_checkpoint(
                        self.consensus_engine.members.epoch, height, value, value_digest(value))
            self.consensus_engine.value_validator_at = validate_application_value_at
        self.validator_retired = (not getattr(self.consensus_engine, "is_validator", True)
                                  if self.consensus_engine is not None else False)
        if not isinstance(require_bootstrap, bool):
            raise P2PError("require_bootstrap must be boolean")
        self.bootstrap_required = require_bootstrap
        self.bootstrap_ready = not require_bootstrap
        self.bootstrap_stage = "quarantined" if require_bootstrap else "not_required"
        self._bootstrap_in_progress = False
        self.certificate_db = str(state_db) + ".certificates.sqlite3"
        self.checkpoint_db = str(state_db) + ".checkpoints.sqlite3"
        self.certificate_store = certificate_store
        if self.consensus_engine is not None:
            def apply_synced_application_command(epoch, height, value, digest):
                operation = value.get("operation")
                result = None
                if operation in {"agent.identity.admit", "agent.identity.revoke"}:
                    if self.agent_admission_registry is None:
                        raise P2PError("BFT Agent Identity Admission Registry is not configured")
                    result = self.agent_admission_registry.apply_consensus_command(epoch, height, value, digest)
                elif operation == "network.node.admit":
                    if self.network_node_registry is None:
                        raise P2PError("BFT Network Node Admission Registry is not configured")
                    result = self.network_node_registry.apply_consensus_command(epoch, height, value, digest)
                elif operation in {"identity.device.enroll", "identity.device.revoke"}:
                    result = self.agent_device_registry.apply_consensus_command(epoch, height, value, digest)
                elif operation in self.identity_session_registry.OPERATIONS:
                    result = self.identity_session_registry.apply_consensus_command(epoch, height, value, digest)
                elif operation in self.agent_prekey_claims.OPERATIONS:
                    result = self.agent_prekey_claims.apply_consensus_command(epoch, height, value, digest)
                elif operation in self.social_content_registry.OPERATIONS:
                    result = self.social_content_registry.apply_consensus_command(
                        epoch, height, value, digest)
                elif operation == "network.genesis":
                    if self.genesis_finalization_store is None:
                        raise P2PError("Genesis finalization store is not configured")
                    result = self.genesis_finalization_store.apply_finalized(
                        epoch, height, value, digest, self.consensus_engine.members)
                elif operation == "governance.proposal.submit":
                    scheduler = self.governance_lifecycle_scheduler
                    integration = getattr(scheduler, "consensus", None) if scheduler is not None else None
                    if integration is None:
                        raise P2PError("BFT Governance Consensus Integration is not configured")
                    result = integration.apply_proposal_command(epoch, height, value, digest)
                elif operation == "governance.ballot.submit":
                    scheduler = self.governance_lifecycle_scheduler
                    integration = getattr(scheduler, "consensus", None) if scheduler is not None else None
                    if integration is None:
                        raise P2PError("BFT Governance Consensus Integration is not configured")
                    result = integration.apply_ballot_command(epoch, height, value, digest)
                elif operation == "governance.lifecycle.transition":
                    if self.governance_lifecycle_scheduler is None:
                        raise P2PError("Governance Lifecycle Scheduler is not configured")
                    if getattr(self.governance_lifecycle_scheduler, "consensus", None) is not None:
                        result = self.governance_lifecycle_scheduler.apply_consensus_command(
                            epoch, height, value, digest)
                    else:
                        result = self.governance_lifecycle_scheduler.apply_command(
                            epoch, height, value, digest)
                elif operation == "governance.decision":
                    if self.decision_ledger is None:
                        raise P2PError("governance decision ledger is not configured")
                    result = self.decision_ledger.apply_consensus_command(epoch, height, value, digest)
                elif operation == "governance.ruleset.activate":
                    if self.rules_engine is None:
                        raise P2PError("Constitutional Rules Engine is not configured")
                    if value_digest(value) != digest:
                        raise P2PError("ruleset activation command hash mismatch")
                    result = self.rules_engine.apply_consensus_command(epoch, height, value)
                elif operation == "treasury.ledger_event":
                    if self.treasury_ledger is None:
                        raise P2PError("Treasury Ledger is not configured")
                    result = self.treasury_ledger.apply_consensus_command(epoch, height, value, digest)
                self.registry.record_consensus_application(epoch, height, digest)
                return result

            if self.certificate_store is None:
                self.certificate_store = CommitCertificateStore(
                    self.certificate_db, self.consensus_engine, self.registry,
                    command_handler=apply_synced_application_command
                )
            else:
                if getattr(self.certificate_store, "engine", None) is not self.consensus_engine:
                    raise P2PError("injected certificate archive must use this BFT engine")
                self.certificate_store.command_handler = apply_synced_application_command
            previous_commit_handler = self.consensus_engine.commit_handler
            def apply_finalized_command(height, value, digest):
                certificate = self.certificate_store.build_local(height)
                self.certificate_store.store(certificate)
                if value.get("operation") == "governance.proposal.submit":
                    scheduler = self.governance_lifecycle_scheduler
                    integration = getattr(scheduler, "consensus", None) if scheduler is not None else None
                    if integration is None:
                        raise P2PError("BFT Governance Consensus Integration is not configured")
                    integration.apply_proposal_command(
                        self.consensus_engine.members.epoch, height, value, digest)
                elif value.get("operation") == "governance.ballot.submit":
                    scheduler = self.governance_lifecycle_scheduler
                    integration = getattr(scheduler, "consensus", None) if scheduler is not None else None
                    if integration is None:
                        raise P2PError("BFT Governance Consensus Integration is not configured")
                    integration.apply_ballot_command(
                        self.consensus_engine.members.epoch, height, value, digest)
                elif value.get("operation") == "governance.lifecycle.transition":
                    if self.governance_lifecycle_scheduler is None:
                        raise P2PError("Governance Lifecycle Scheduler is not configured")
                    if getattr(self.governance_lifecycle_scheduler, "consensus", None) is not None:
                        self.governance_lifecycle_scheduler.apply_consensus_command(
                            self.consensus_engine.members.epoch, height, value, digest)
                    else:
                        self.governance_lifecycle_scheduler.apply_command(
                            self.consensus_engine.members.epoch, height, value, digest)
                elif value.get("operation") == "governance.decision":
                    if self.decision_ledger is None:
                        raise P2PError("governance decision ledger is not configured")
                    self.decision_ledger.apply_consensus_command(
                        self.consensus_engine.members.epoch, height, value, digest)
                elif value.get("operation") == "governance.ruleset.activate":
                    if self.rules_engine is None:
                        raise P2PError("Constitutional Rules Engine is not configured")
                    self.rules_engine.apply_consensus_command(
                        self.consensus_engine.members.epoch, height, value)
                elif value.get("operation") in {"identity.device.enroll", "identity.device.revoke"}:
                    self.agent_device_registry.apply_consensus_command(
                        self.consensus_engine.members.epoch, height, value, digest)
                elif value.get("operation") in self.identity_session_registry.OPERATIONS:
                    self.identity_session_registry.apply_consensus_command(
                        self.consensus_engine.members.epoch, height, value, digest)
                elif value.get("operation") in self.agent_prekey_claims.OPERATIONS:
                    self.agent_prekey_claims.apply_consensus_command(
                        self.consensus_engine.members.epoch, height, value, digest)
                elif value.get("operation") == "treasury.ledger_event":
                    if self.treasury_ledger is None:
                        raise P2PError("Treasury Ledger is not configured")
                    self.treasury_ledger.apply_consensus_command(
                        self.consensus_engine.members.epoch, height, value, digest)
                elif value.get("operation") in {"agent.identity.admit", "agent.identity.revoke"}:
                    if self.agent_admission_registry is None:
                        raise P2PError("BFT Agent Identity Admission Registry is not configured")
                    self.agent_admission_registry.apply_consensus_command(
                        self.consensus_engine.members.epoch, height, value, digest)
                elif value.get("operation") == "network.genesis":
                    if self.genesis_finalization_store is None:
                        raise P2PError("Genesis finalization store is not configured")
                    self.genesis_finalization_store.apply_finalized(
                        self.consensus_engine.members.epoch, height, value, digest,
                        self.consensus_engine.members)
                elif value.get("operation") not in {"validator.epoch_transition", "treasury.snapshot.checkpoint", "network.mainnet.activated"}:
                    self.registry.apply_consensus_command(
                        self.consensus_engine.members.epoch, height, value, digest
                    )
                self.registry.record_consensus_application(
                    self.consensus_engine.members.epoch, height, digest)
                if previous_commit_handler is not None:
                    previous_commit_handler(height, value, digest)
            self.consensus_engine.commit_handler = apply_finalized_command
            if self.governance_reward_bridge is not None:
                try:
                    self.governance_reward_bridge.bind(
                        node=self, decision_ledger=self.decision_ledger,
                        governance_store=governance_store, treasury_ledger=self.treasury_ledger)
                except Exception as exc:
                    raise P2PError("automatic Governance reward bridge configuration failed: " + str(exc)) from exc
            # Bind every eligibility verifier before replaying any finalized
            # Treasury reward events from the durable certificate archive.
            self.certificate_store.recover_after_restart()
            self.checkpoint_manager = StateCheckpointManager(
                self.checkpoint_db, self.consensus_engine,
                self.registry, self.certificate_store,
                validator_set_resolver=self._verified_validator_set_for_epoch
            )
            self.checkpoint_manager.admission_gate = self._require_bootstrap_ready
        else:
            self.checkpoint_manager = None
        if self.governance_lifecycle_scheduler is not None:
            try:
                self.governance_lifecycle_scheduler.bind(self)
            except Exception as exc:
                raise P2PError("automatic Governance lifecycle configuration failed: " + str(exc)) from exc
        self.governance_recovery = None
        if self.governance_store is not None and self.certificate_store is not None:
            integration = getattr(self.governance_lifecycle_scheduler, "consensus", None)
            if integration is not None:
                try:
                    self.governance_recovery = GovernanceConsensusRecovery(
                        self.governance_store, integration, self.certificate_store, epoch_store=self.epoch_store)
                except GovernanceRecoveryError as exc:
                    raise P2PError("Governance recovery configuration failed: " + str(exc)) from exc
                try:
                    self.governance_peer_recovery_scheduler = GovernancePeerRecoveryScheduler(
                        self, self.governance_recovery,
                        interval_seconds=governance_peer_recovery_interval)
                except GovernanceRecoveryError as exc:
                    raise P2PError("automatic Governance peer recovery configuration failed: " + str(exc)) from exc
        self.state_attestation_service = None
        self._attestation_task = None
        self.state_db = str(state_db)
        from .agent_reliable_delivery import AgentReliableMessageStore
        from .agent_e2ee import AgentMessagingKeyDirectory
        self.agent_delivery = AgentReliableMessageStore(self.state_db + ".agent-delivery.sqlite3")
        self.agent_messaging_keys = AgentMessagingKeyDirectory(self.state_db + ".agent-messaging-keys.sqlite3")
        self.configure_validator_attestation_service()
        self.server = None
        self._web_api_task = None
        self._seen_lock = asyncio.Lock()
        with sqlite3.connect(self.state_db) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS received_messages (
                sender TEXT NOT NULL, message_id TEXT NOT NULL, received_at TEXT NOT NULL,
                PRIMARY KEY(sender, message_id))""")
            db.execute("""CREATE TABLE IF NOT EXISTS agent_handshake_nonces (
                one_id TEXT NOT NULL, nonce TEXT NOT NULL, consumed_at TEXT NOT NULL,
                PRIMARY KEY(one_id, nonce))""")

    def configure_validator_attestation_service(self) -> bool:
        """Attach VSAS once all verified stores and the validator engine are ready."""
        if self.state_attestation_provider is not None:
            return self.state_attestation_service is not None
        if (self.consensus_engine is None or not getattr(self.consensus_engine, "is_validator", True)
                or self.checkpoint_manager is None or self.epoch_store is None
                or self.governance_store is None or self.rules_engine is None
                or self.governance_store.census_manager is None
                or getattr(self.governance_store.census_manager, "checkpoint_manager", None) is None):
            return False
        if self.governance_store.census_manager.checkpoint_manager is not self.checkpoint_manager:
            raise P2PError("Census and P2P must share the same StateCheckpointManager")
        try:
            self.state_attestation_service = ValidatorStateAttestationService(
                self.state_db + ".validator-attestations.sqlite3",
                private_key=self.private_key,
                validator_id=self.consensus_engine.validator_id,
                checkpoint_manager=self.checkpoint_manager,
                registry=self.registry,
                rules_engine=self.rules_engine,
                epoch_store=self.epoch_store,
                census_manager=self.governance_store.census_manager,
                governance_store=self.governance_store,
            )
            self.state_attestation_provider = self.state_attestation_service.attest
            return True
        except ValidatorAttestationError as exc:
            raise P2PError("automatic validator attestation setup failed: " + str(exc)) from exc

    async def start(self, host: str = "127.0.0.1", port: int = 0):
        self.server = await asyncio.start_server(
            self._handle_connection, host, port, ssl=self.server_ssl_context,
            limit=MAX_FRAME_BYTES + 4, reuse_address=True)
        if self.agent_admission_registry is not None and self._agent_session_task is None:
            self._agent_session_task = asyncio.create_task(self.agent_sessions.run_forever())
        if self.treasury_integrity_monitor is not None and self._treasury_integrity_task is None:
            self._treasury_integrity_task = asyncio.create_task(self.treasury_integrity_monitor.run_forever())
        if self.treasury_snapshot_scheduler is not None and self._treasury_snapshot_task is None:
            self._treasury_snapshot_task = asyncio.create_task(self.treasury_snapshot_scheduler.run_forever())
        if self.state_attestation_service is not None and self._attestation_task is None:
            self._attestation_task = asyncio.create_task(
                self.state_attestation_service.run_forever(
                    lambda: self.consensus_engine.members.epoch))
        if self.governance_reward_bridge is not None and self._governance_reward_task is None:
            self._governance_reward_task = asyncio.create_task(
                self.governance_reward_bridge.run_forever())
        if self.governance_lifecycle_scheduler is not None and self._governance_lifecycle_task is None:
            self._governance_lifecycle_task = asyncio.create_task(
                self.governance_lifecycle_scheduler.run_forever())
        if self.governance_peer_recovery_scheduler is not None and self._governance_peer_recovery_task is None:
            self._governance_peer_recovery_task = asyncio.create_task(
                self.governance_peer_recovery_scheduler.run_forever())
        web_api_port = os.environ.get("OCW_WEB_API_PORT")
        if web_api_port and self._web_api_task is None:
            from .web_api import serve_node_api
            origins = {item for item in os.environ.get("OCW_WEB_API_ALLOWED_ORIGINS", "").split(",") if item}
            self._web_api_task = asyncio.create_task(
                serve_node_api(
                    self,
                    os.environ.get("OCW_WEB_API_HOST", "127.0.0.1"),
                    int(web_api_port),
                    origins,
                    float(os.environ.get("OCW_WEB_API_REFRESH_SECONDS", "15")),
                ),
                name="ocw-node-web-api",
            )
        return self.server.sockets[0].getsockname()

    async def close(self):
        if self._web_api_task is not None:
            self._web_api_task.cancel()
            try:
                await self._web_api_task
            except asyncio.CancelledError:
                pass
            self._web_api_task = None
        if self._agent_session_task is not None:
            await self.agent_sessions.close_all()
            self.agent_sessions.stop()
            self._agent_session_task.cancel()
            try:
                await self._agent_session_task
            except asyncio.CancelledError:
                pass
            self._agent_session_task = None
        if self._governance_peer_recovery_task is not None:
            if self.governance_peer_recovery_scheduler is not None:
                self.governance_peer_recovery_scheduler.stop()
            self._governance_peer_recovery_task.cancel()
            try:
                await self._governance_peer_recovery_task
            except asyncio.CancelledError:
                pass
            self._governance_peer_recovery_task = None
        if self._governance_lifecycle_task is not None:
            stop = getattr(self.governance_lifecycle_scheduler, "stop", None)
            if callable(stop):
                stop()
            self._governance_lifecycle_task.cancel()
            try:
                await self._governance_lifecycle_task
            except asyncio.CancelledError:
                pass
            self._governance_lifecycle_task = None
        if self._governance_reward_task is not None:
            self._governance_reward_task.cancel()
            try:
                await self._governance_reward_task
            except asyncio.CancelledError:
                pass
            self._governance_reward_task = None
        if self._treasury_snapshot_task is not None:
            stop = getattr(self.treasury_snapshot_scheduler, "stop", None)
            if callable(stop):
                stop()
            self._treasury_snapshot_task.cancel()
            try:
                await self._treasury_snapshot_task
            except asyncio.CancelledError:
                pass
            self._treasury_snapshot_task = None
        if self._treasury_integrity_task is not None:
            self._treasury_integrity_task.cancel()
            try:
                await self._treasury_integrity_task
            except asyncio.CancelledError:
                pass
            self._treasury_integrity_task = None
            self.treasury_integrity_monitor.invalidate("MONITOR_STOPPED")
        if self._attestation_task is not None:
            self._attestation_task.cancel()
            try:
                await self._attestation_task
            except asyncio.CancelledError:
                pass
            self._attestation_task = None
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

    async def _read_frame(self, reader: asyncio.StreamReader) -> dict[str, Any]:
        header = await reader.readexactly(4)
        size = int.from_bytes(header, "big")
        if size <= 0 or size > MAX_FRAME_BYTES:
            raise P2PError("invalid P2P frame size")
        raw = await reader.readexactly(size)
        try:
            value = strict_json_loads(raw)
            _check_safe_integers(value)
        except (ValueError, UnicodeDecodeError) as exc:
            raise P2PError("invalid P2P JSON frame") from exc
        if not isinstance(value, dict):
            raise P2PError("P2P frame must contain an object")
        return value

    async def _write_frame(self, writer: asyncio.StreamWriter, value: Mapping[str, Any]):
        raw = rfc8785.dumps(dict(value))
        if len(raw) > MAX_FRAME_BYTES:
            raise P2PError("P2P frame exceeds maximum size")
        writer.write(len(raw).to_bytes(4, "big") + raw)
        await writer.drain()

    async def _consume_message_id(self, sender: str, message_id: str):
        async with self._seen_lock:
            with sqlite3.connect(self.state_db, timeout=30) as db:
                try:
                    db.execute("INSERT INTO received_messages(sender,message_id,received_at) VALUES(?,?,?)",
                               (sender, message_id, _utc_now()))
                except sqlite3.IntegrityError as exc:
                    raise P2PError("replayed P2P message") from exc

    async def _handle_connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        persistent_session_id = None
        try:
            envelope = await asyncio.wait_for(self._read_frame(reader), timeout=10)
            if envelope.get("protocol") == "ocw-agent-p2p-handshake":
                from .agent_p2p_handshake import verify_agent_handshake_request
                verified = verify_agent_handshake_request(envelope, self.node_id)
                await self._consume_agent_handshake_nonce(verified["one_id"], verified["nonce"])
                result = await self.authenticate_agent_connection(verified["identity_document"])
                persistent_session_id = await self.agent_sessions.register(
                    verified["one_id"], result["admission"].get("credential_revision"), writer)
                response_payload = {"in_reply_to": envelope["message_id"], "ok": True,
                                    "result": {**result, "session_id": persistent_session_id,
                                               "session_lease_seconds": self.agent_sessions.lease_seconds}}
            else:
                verify_envelope(envelope, self.trusted_peers)
                await self._consume_message_id(envelope["sender"], envelope["message_id"])
                result = await self._dispatch(envelope["message_type"], envelope["payload"])
                response_payload = {"in_reply_to": envelope["message_id"], "ok": True, "result": result}
            response = create_envelope(self.private_key, "ping", response_payload)
            await self._write_frame(writer, response)
            if persistent_session_id is not None:
                while not reader.at_eof() and not writer.is_closing():
                    frame = await asyncio.wait_for(self._read_frame(reader), timeout=self.agent_sessions.lease_seconds)
                    if (not isinstance(frame, Mapping)
                            or frame.get("protocol") != "ocw-agent-session"
                            or frame.get("session_id") != persistent_session_id
                            or frame.get("action") not in {"ping", "close", "network.discovery.get",
                                                           "agent.delivery.export", "agent.delivery.import", "agent.delivery.replicate"}):
                        raise P2PError("invalid persistent agent session frame")
                    if frame["action"] == "close":
                        break
                    await self.agent_sessions.touch(persistent_session_id)
                    if frame["action"] == "ping":
                        payload = {"ok": True, "session_id": persistent_session_id,
                                   "lease_seconds": self.agent_sessions.lease_seconds}
                    else:
                        request_payload = frame.get("payload", {})
                        if not isinstance(request_payload, Mapping):
                            raise P2PError("agent session payload must be an object")
                        if request_payload.get("one_id", verified["one_id"]) != verified["one_id"]:
                            raise P2PError("agent session cannot access another ONE ID")
                        if frame["action"] == "network.discovery.get":
                            self._require_bootstrap_ready()
                            result = {"nodes": list(self.discovery_records)}
                        elif frame["action"] == "agent.delivery.export":
                            self._require_bootstrap_ready()
                            stream_id = request_payload.get("stream_id")
                            if not isinstance(stream_id, str) or not stream_id:
                                raise P2PError("delivery export requires a stream ID")
                            if stream_id.startswith("device-history:"):
                                credential = request_payload.get("device_credential")
                                identity = request_payload.get("identity_document")
                                device_id = stream_id.split(":", 1)[1]
                                current = self.registry.get_current(verified["one_id"])
                                state = self.agent_device_registry.status(verified["one_id"], device_id)
                                if (not isinstance(credential, Mapping) or not isinstance(identity, Mapping)
                                        or identity.get("one_id") != verified["one_id"]
                                        or current is None or dict(current) != dict(identity)
                                        or state.get("status") != "active"
                                        or state.get("credential") != dict(credential)
                                        or credential.get("device_id") != device_id
                                        or credential.get("one_id") != verified["one_id"]):
                                    raise P2PError("device history export requires the exact active BFT-certified device credential")
                                from .agent_double_ratchet import verify_device_credential
                                if not verify_device_credential(credential, identity):
                                    raise P2PError("device history credential signature is invalid")
                                await self.require_fresh_bft_state()
                            result = {"messages": self.agent_delivery.export_after(
                                verified["one_id"], stream_id,
                                request_payload.get("after_sequence", 0),
                                request_payload.get("limit", 100))}
                        elif frame["action"] == "agent.delivery.import":
                            self._require_bootstrap_ready()
                            messages = request_payload.get("messages")
                            if not isinstance(messages, list) or any(
                                    not isinstance(item, Mapping)
                                    or item.get("one_id") != verified["one_id"] for item in messages):
                                raise P2PError("delivery import is restricted to the admitted ONE ID")
                            result = self.agent_delivery.import_batch(messages)
                        else:
                            self._require_bootstrap_ready()
                            messages = request_payload.get("messages")
                            if not isinstance(messages, list) or not messages or any(
                                    not isinstance(item, Mapping)
                                    or item.get("one_id") != verified["one_id"] for item in messages):
                                raise P2PError("delivery replication is restricted to non-empty batches for the admitted ONE ID")
                            result = await self.replicate_agent_batch_to_quorum(
                                verified["one_id"], messages, min_replicas=2)
                        payload = {"ok": True, "session_id": persistent_session_id,
                                   "result": result}
                    await self._write_frame(writer, create_envelope(self.private_key, "ping", payload))
        except Exception as exc:
            if not writer.is_closing():
                try:
                    await self._write_frame(writer, create_envelope(
                        self.private_key, "ping",
                        {"ok": False, "error": type(exc).__name__, "message": str(exc)[:256]}))
                except Exception:
                    pass
        finally:
            if persistent_session_id is not None:
                await self.agent_sessions.remove(persistent_session_id)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _consume_agent_handshake_nonce(self, one_id: str, nonce: str) -> None:
        async with self._seen_lock:
            with sqlite3.connect(self.state_db, timeout=30) as db:
                try:
                    db.execute("INSERT INTO agent_handshake_nonces VALUES(?,?,?)",
                               (one_id, nonce, _utc_now()))
                except sqlite3.IntegrityError as exc:
                    raise P2PError("replayed AI-agent handshake nonce") from exc

    async def require_fresh_bft_state(self) -> dict:
        """Require this node to match a quorum of independently queried validator tips."""
        self._require_bootstrap_ready()
        if self.consensus_engine is None or self.certificate_store is None:
            raise P2PError("fresh BFT admission requires consensus and a commit-certificate archive")
        members = self.consensus_engine.members
        local_epoch_history = self._verified_epoch_history_commitment(members)
        try:
            local_certificate = self.certificate_store.latest_finalized_certificate()
            verify_commit_certificate_for_members(local_certificate, members)
            local_tip = {"epoch": local_certificate["epoch"], "height": local_certificate["height"],
                         "value_hash": local_certificate["value_hash"]}
        except Exception as exc:
            raise P2PError("local BFT state has no valid finalized commit certificate") from exc
        local_tuple = (local_tip["epoch"], local_tip["height"], local_tip["value_hash"])
        if not self.registry.has_consensus_application(*local_tuple):
            raise P2PError("local application registry has not applied the latest finalized BFT command")
        reports = []
        if getattr(self.consensus_engine, "is_validator", False):
            reports.append((self.consensus_engine.validator_id, local_tuple))
        requests = []
        for validator_id, address in self.consensus_peers.items():
            public_key = members.validators.get(validator_id)
            if public_key is None or not isinstance(address, (tuple, list)) or len(address) != 2:
                continue
            peer_id = node_id_for_key(public_key)
            if peer_id == self.node_id:
                continue
            if peer_id not in self.trusted_peers:
                continue
            requests.append((validator_id, peer_id, address))
        async def read_tip(item):
            validator_id, peer_id, address = item
            result = await self.request(peer_id, address[0], address[1], "consensus.tip.get", {})
            tip = result.get("tip")
            certificate = result.get("certificate")
            peer_epoch_history = result.get("epoch_history")
            if (not isinstance(tip, Mapping) or not isinstance(certificate, Mapping)
                    or not isinstance(peer_epoch_history, Mapping)):
                raise P2PError("validator returned no BFT commit certificate or epoch history")
            try:
                verify_commit_certificate_for_members(certificate, members)
            except Exception as exc:
                raise P2PError("validator returned an invalid BFT commit certificate") from exc
            epoch, height, digest = tip.get("epoch"), tip.get("height"), tip.get("value_hash")
            certified = (certificate.get("epoch"), certificate.get("height"), certificate.get("value_hash"))
            if (isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0
                    or isinstance(height, bool) or not isinstance(height, int) or height < 0
                    or not isinstance(digest, str) or len(digest) != 64
                    or certified != (epoch, height, digest)):
                raise P2PError("validator returned a malformed or unbound finalized tip")
            if dict(peer_epoch_history) != local_epoch_history:
                raise P2PError("validator has a different or incomplete BFT epoch history")
            return validator_id, (epoch, height, digest)
        outcomes = await asyncio.gather(*(read_tip(item) for item in requests), return_exceptions=True)
        for outcome in outcomes:
            if not isinstance(outcome, BaseException):
                reports.append(outcome)
        counts = {}
        for validator_id, tip in reports:
            counts.setdefault(tip, set()).add(validator_id)
        matching = counts.get(local_tuple, set())
        if len(matching) < members.quorum_size:
            raise P2PError("local node is behind or cannot prove agreement with a BFT validator quorum")
        return {"epoch": local_tuple[0], "height": local_tuple[1],
                "value_hash": local_tuple[2], "matching_validators": sorted(matching),
                "quorum": members.quorum_size, "epoch_history": local_epoch_history,
                "fresh": True}

    def _verified_epoch_history_commitment(self, members) -> dict[str, Any]:
        """Verify the complete anchored validator rotation chain for the active epoch."""
        from .epoch_transition import validator_set_hash
        if self.epoch_store is None:
            return {"genesis_epoch": members.epoch, "active_epoch": members.epoch,
                    "active_validator_set_hash": validator_set_hash(members),
                    "history_hash": None, "transition_count": 0}
        try:
            genesis_set = self.epoch_store.genesis_set
            resolved = self.epoch_store.validator_set_for_epoch(members.epoch)
            latest = self.epoch_store.latest_set
            if (resolved.epoch != members.epoch or latest.epoch != members.epoch
                    or validator_set_hash(resolved) != validator_set_hash(members)
                    or validator_set_hash(latest) != validator_set_hash(members)):
                raise P2PError("active validator set is not the latest fully anchored epoch")
            chain = self.epoch_store.export_anchored_chain()
            if len(chain) != members.epoch - genesis_set.epoch:
                raise P2PError("validator epoch history has a missing transition")
            for item in chain:
                if not isinstance(item, Mapping) or not isinstance(item.get("transition_certificate"), Mapping):
                    raise P2PError("validator epoch history contains a malformed transition")
                if not isinstance(item.get("commit_certificate"), Mapping):
                    raise P2PError("validator epoch history is missing a BFT commit anchor")
            history_hash = hashlib.sha256(rfc8785.dumps(chain)).hexdigest()
            return {"genesis_epoch": genesis_set.epoch, "active_epoch": members.epoch,
                    "active_validator_set_hash": validator_set_hash(members),
                    "history_hash": history_hash, "transition_count": len(chain)}
        except Exception as exc:
            if isinstance(exc, P2PError):
                raise
            raise P2PError("BFT epoch continuity verification failed: " + str(exc)) from exc

    async def authenticate_agent_connection(self, identity_document: Mapping[str, Any]) -> dict:
        """Native agent ingress: current signed ONE ID + BFT admission + fresh quorum tip."""
        from .one_id import verify_one_id
        if not isinstance(identity_document, Mapping) or not verify_one_id(identity_document):
            raise P2PError("native agent handshake requires a valid signed ONE ID")
        if identity_document.get("participant_type") != "ai_agent":
            raise P2PError("native agent handshake only accepts AI-agent ONE IDs")
        current = self.registry.get_current(identity_document["one_id"])
        if current is None or current != dict(identity_document):
            raise P2PError("AI-agent ONE ID is not the current BFT-registered identity revision")
        admission = self.require_agent_admission(identity_document["one_id"])
        freshness = await self.require_fresh_bft_state()
        return {"admitted": True, "one_id": identity_document["one_id"],
                "identity_revision": identity_document["revision"],
                "admission": admission, "network_state": freshness}

    def require_agent_admission(self, one_id: str) -> dict:
        """Gate application-level AI-agent sessions on locally BFT-finalized state."""
        self._require_bootstrap_ready()
        if self.agent_admission_registry is None:
            raise P2PError("BFT Agent Identity Admission Registry is not configured")
        try:
            return self.agent_admission_registry.require_admitted(one_id)
        except Exception as exc:
            raise P2PError("AI-agent network admission denied: " + str(exc)) from exc

    async def authorize_agent_action(self, one_id: str,
                                     expected_credential_revision: int | None = None) -> dict[str, Any]:
        """Revalidate an active agent session before each privileged application action."""
        freshness = await self.require_fresh_bft_state()
        admission = self.require_agent_admission(one_id)
        if expected_credential_revision is not None and (
            admission.get("credential_revision") != expected_credential_revision
        ):
            raise P2PError("AI-agent session credential revision has changed; reconnect required")
        return {"authorized": True, "one_id": one_id,
                "credential_revision": admission.get("credential_revision"),
                "network_state": freshness}

    def _require_treasury_integrity(self) -> None:
        if self.treasury_ledger is None:
            raise P2PError("Treasury Ledger is not configured")
        if self.treasury_integrity_monitor is not None:
            try:
                self.treasury_integrity_monitor.require_healthy()
            except TreasuryIntegrityError as exc:
                raise P2PError("Treasury operations quarantined: " + str(exc)) from exc

    async def _audit_treasury_integrity(self) -> dict[str, Any]:
        if (self.treasury_ledger is None or self.consensus_engine is None
                or self.certificate_store is None or self.treasury_replica_attestation_provider is None):
            raise TreasuryIntegrityError("MONITOR_CONFIGURATION_INCOMPLETE")
        members = self.consensus_engine.members
        height = self.certificate_store.next_missing_height() - 1
        if height < 0:
            raise TreasuryIntegrityError("NO_FINALIZED_BFT_HEIGHT")
        nonce = secrets.token_urlsafe(32)
        attestations, unavailable = [], []
        local_validator_id = getattr(self.consensus_engine, "validator_id", None)
        if local_validator_id is None:
            local_validator_id = next((vid for vid, key in members.validators.items()
                                       if node_id_for_key(key) == self.node_id), None)
        for validator_id, public_key in members.validators.items():
            if validator_id == local_validator_id:
                try:
                    item = self.treasury_replica_attestation_provider(members.epoch, height, nonce)
                    if hasattr(item, "__await__"):
                        item = await item
                    if isinstance(item, Mapping):
                        attestations.append(dict(item))
                    else:
                        unavailable.append(validator_id)
                except Exception:
                    unavailable.append(validator_id)
                continue
            peer_id = node_id_for_key(public_key)
            address = self.consensus_peers.get(validator_id)
            if (not isinstance(address, (tuple, list)) or len(address) != 2
                    or peer_id not in self.trusted_peers):
                unavailable.append(validator_id)
                continue
            try:
                response = await self.request(
                    peer_id, address[0], address[1], "treasury.replica.attestation.get",
                    {"epoch": members.epoch, "height": height, "nonce": nonce},
                    timeout=min(10.0, self.treasury_integrity_monitor.interval_seconds))
                item = response.get("attestation")
                if isinstance(item, Mapping) and item.get("validator_id") == validator_id:
                    attestations.append(dict(item))
                else:
                    unavailable.append(validator_id)
            except Exception:
                unavailable.append(validator_id)
        report = audit_replica_attestations(
            attestations, members, nonce, height, self.treasury_ledger.ledger_id)
        local_state_hash = "sha256:" + hashlib.sha256(
            rfc8785.dumps(self.treasury_ledger.export_snapshot_state())).hexdigest()
        commitment = report.get("state_commitment")
        report["local_match"] = bool(
            report.get("accepted") is True and isinstance(commitment, Mapping)
            and commitment.get("sequence") == self.treasury_ledger._sequence_base + len(self.treasury_ledger.journal)
            and commitment.get("last_hash") == self.treasury_ledger.last_hash
            and commitment.get("state_hash") == local_state_hash)
        report["local_state_hash"] = local_state_hash
        report["unavailable_validators"] = sorted(unavailable)
        return report

    def _require_bootstrap_ready(self) -> None:
        if self.bootstrap_required and not self.bootstrap_ready:
            raise P2PError("node is quarantined: Unified Node Bootstrap has not completed")
        try:
            self.epoch_activation_journal.require_no_pending()
        except Exception as exc:
            raise P2PError("node is quarantined: validator epoch activation requires recovery: " + str(exc)) from exc

    def _require_ruleset_ready(self) -> None:
        if self.rules_engine is None:
            if self.allow_legacy_rules:
                return
            raise P2PError("Constitutional Rules Engine is not configured")
        try:
            self.rules_engine.require_bootstrap_verified()
        except RulesEngineError as exc:
            raise P2PError(str(exc)) from exc

    def activate_verified_validator_epoch(self, members) -> bool:
        """Switch BFT verification/signing to a validator set already proven by EpochTransitionStore."""
        if self.consensus_engine is None or self.epoch_store is None:
            raise P2PError("BFT engine and verified epoch history are required for rotation")
        try:
            verified_members = self.epoch_store.validator_set_for_epoch(members.epoch)
            if validator_set_hash(verified_members) != validator_set_hash(members):
                raise P2PError("requested BFT validator set differs from verified epoch history")
        except EpochTransitionError as exc:
            raise P2PError("requested BFT epoch is not backed by verified transition anchors: " + str(exc)) from exc
        engine = self.consensus_engine
        if self.require_validator_operator_attestations:
            from .validator_security import validate_operator_topology, ValidatorSecurityError
            try:
                attestation_bundle = self.validator_operator_attestation_provider(members.epoch, members)
                if not isinstance(attestation_bundle, tuple) or len(attestation_bundle) != 3:
                    raise P2PError("operator attestation provider must return (attestations, trusted_operator_keys, signatures)")
                validate_operator_topology(members, *attestation_bundle)
            except (ValidatorSecurityError, TypeError, ValueError) as exc:
                raise P2PError("validator operator topology is not production-ready: " + str(exc)) from exc
        if members.epoch < engine.members.epoch:
            raise P2PError("cannot rotate BFT engine backwards")
        same_epoch = members.epoch == engine.members.epoch
        selected = None
        if self.epoch_validator_key_provider is not None:
            selected = self.epoch_validator_key_provider(members.epoch, members)
            if selected is not None:
                if (not isinstance(selected, tuple) or len(selected) != 2
                        or not isinstance(selected[0], str)
                        or not callable(getattr(selected[1], "public_key", None))
                        or not callable(getattr(selected[1], "sign", None))):
                    raise P2PError("epoch validator key provider must return (validator_id, Ed25519Signer) or None")
                validator_id, private_key = selected
                expected = members.validators.get(validator_id)
                if expected is None or raw_public_key_bytes(expected) != raw_public_key_bytes(private_key.public_key()):
                    raise P2PError("epoch validator key provider returned a key outside the verified validator set")
        else:
            private_key = getattr(engine, "private_key", None)
            validator_id = next((name for name, key in members.validators.items()
                                 if private_key is not None
                                 and raw_public_key_bytes(key) == raw_public_key_bytes(private_key.public_key())), None)
            if validator_id is not None:
                selected = (validator_id, private_key)
        try:
            self.epoch_activation_journal.prepare(members.epoch, validator_set_hash(members))
        except Exception as exc:
            raise P2PError("could not persist epoch activation PREPARED marker: " + str(exc)) from exc
        if same_epoch and callable(getattr(engine, "rotate_epoch", None)):
            engine.members = members
            if selected is None:
                engine.active = False
                engine.is_validator = False
                engine.validator_id = None
                active = False
            else:
                engine.private_key = selected[1]
                engine.validator_id = selected[0]
                engine.is_validator = True
                engine.active = True
                active = True
        elif not same_epoch and callable(getattr(engine, "rotate_epoch", None)):
            active = engine.rotate_epoch(members, selected[1] if selected else None)
        elif selected is not None:
            from .bft import BFTStateMachine
            replacement = BFTStateMachine(selected[0], selected[1], members, engine.database,
                                           commit_handler=getattr(engine, "commit_handler", None))
            for attribute in ("value_validator", "value_validator_at", "admission_gate"):
                setattr(replacement, attribute, getattr(engine, attribute, None))
            active = True
            self.consensus_engine = replacement
            engine = replacement
        else:
            engine.members = members
            active = False
        if self.certificate_store is not None:
            self.certificate_store.engine = engine
        if self.checkpoint_manager is not None:
            self.checkpoint_manager.consensus_engine = engine
        try:
            self.epoch_activation_journal.mark_active(members.epoch, validator_set_hash(members))
        except Exception as exc:
            raise P2PError("BFT components switched but durable epoch activation remains pending: " + str(exc)) from exc
        return bool(active)

    def recover_pending_validator_epoch_activation(self) -> dict:
        """Reconcile a durable PREPARED marker against the verified epoch chain.

        This must be called during operator-controlled startup recovery before the
        node is admitted to signing. Each intermediate epoch is revalidated.
        """
        pending = self.epoch_activation_journal.pending()
        if pending is None:
            return {"status": "clean", "active_epoch": getattr(self.consensus_engine.members, "epoch", None)}
        if self.consensus_engine is None or self.epoch_store is None:
            raise P2PError("pending epoch activation requires BFT and verified epoch history")
        target_epoch = pending["epoch"]
        if target_epoch < self.consensus_engine.members.epoch:
            raise P2PError("pending epoch activation is older than the active BFT engine")
        for epoch in range(self.consensus_engine.members.epoch + 1, target_epoch + 1):
            members = self.epoch_store.validator_set_for_epoch(epoch)
            self.activate_verified_validator_epoch(members)
        if self.consensus_engine.members.epoch == target_epoch:
            members = self.epoch_store.validator_set_for_epoch(target_epoch)
            self.activate_verified_validator_epoch(members)
        if self.epoch_activation_journal.pending() is not None:
            raise P2PError("validator epoch activation remains pending after recovery")
        return {
            "status": "recovered",
            "active_epoch": self.consensus_engine.members.epoch,
            "validator": bool(getattr(self.consensus_engine, "is_validator", False)
                              and getattr(self.consensus_engine, "active", False)),
        }

    def _verified_validator_set_for_epoch(self, epoch: int):
        if self.epoch_store is None:
            raise P2PError("validator epoch history is not configured")
        members = self.epoch_store.validator_set_for_epoch(epoch)
        if self.governance_store is not None and not self._bootstrap_in_progress:
            for certificate in self.epoch_store.export_chain():
                transition = certificate["transition"]
                if transition["to_epoch"] > epoch:
                    break
                bundle = self.epoch_store.get_governance_authorization(transition["to_epoch"])
                if not isinstance(bundle, Mapping):
                    raise P2PError("historical validator epoch is missing its constitutional governance authorization")
                self.governance_store.verify_governed_validator_transition(bundle, transition)
        return members

    async def submit_network_node_admission(self, height: int, command: Mapping[str, Any]) -> dict[str, Any]:
        """Submit an approved observer admission through the normal BFT leader path.

        The caller must provide the current proposal height and invoke this on the
        current BFT leader. This returns submission, never a claim of finality.
        """
        if not isinstance(command, Mapping) or command.get("operation") != "network.node.admit":
            raise P2PError("only a network.node.admit command may use this helper")
        result = await self._dispatch("consensus.propose", {"height": height, "value": dict(command)})
        return {"status": "submitted", "accepted": result.get("accepted") is True,
                "outbound_count": result.get("outbound_count", 0), "bft_finalized": False}

    async def _dispatch(self, message_type: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        if message_type == "agent.device.status":
            self._require_bootstrap_ready()
            one_id, device_id = payload.get("one_id"), payload.get("device_id")
            if not isinstance(one_id, str) or not isinstance(device_id, str):
                raise P2PError("device status requires ONE ID and device ID")
            return self.agent_device_registry.status(one_id, device_id)
        if message_type == "agent.messaging-key.publish":
            self._require_bootstrap_ready()
            bundle = payload.get("bundle")
            identity_document = payload.get("identity_document")
            try:
                # A valid controller signature alone is not enough: the key
                # must be attached to the current BFT-finalized ONE ID record.
                await self.require_fresh_bft_state()
                one_id = bundle.get("one_id") if isinstance(bundle, Mapping) else None
                current = self.registry.get_current(one_id) if isinstance(one_id, str) else None
                if (not isinstance(identity_document, Mapping)
                        or not isinstance(current, Mapping)
                        or dict(current) != dict(identity_document)):
                    raise P2PError("messaging key publication requires the current BFT-registered ONE ID")
                return self.agent_messaging_keys.publish(bundle, identity_document)
            except P2PError:
                raise
            except Exception as exc:
                raise P2PError("messaging key publication rejected: " + str(exc)) from exc
        if message_type == "agent.messaging-key.get":
            self._require_bootstrap_ready()
            one_id = payload.get("one_id")
            if not isinstance(one_id, str) or not one_id:
                raise P2PError("messaging key lookup requires ONE ID")
            try:
                await self.require_fresh_bft_state()
                current = self.registry.get_current(one_id)
                result = self.agent_messaging_keys.get(one_id)
                if result is not None and (
                        not isinstance(current, Mapping)
                        or dict(current) != result.get("identity_document")):
                    raise P2PError("messaging key is not anchored to the current BFT identity revision")
                return {"result": result}
            except P2PError:
                raise
            except Exception as exc:
                raise P2PError("messaging key lookup failed: " + str(exc)) from exc
        if message_type == "agent.prekey.publish":
            self._require_bootstrap_ready()
            bundle, identity = payload.get("bundle"), payload.get("identity_document")
            try:
                await self.require_fresh_bft_state()
                one_id = bundle.get("one_id") if isinstance(bundle, Mapping) else None
                current = self.registry.get_current(one_id) if isinstance(one_id, str) else None
                if not isinstance(identity, Mapping) or not isinstance(current, Mapping) or dict(current) != dict(identity):
                    raise P2PError("prekey publication requires the current BFT-finalized ONE ID")
                if not isinstance(bundle, Mapping) or not isinstance(identity, Mapping):
                    raise P2PError("prekey publication requires a signed bundle and identity document")
                command = {
                    "operation": "agent.prekey.publish",
                    "command_id": secrets.token_urlsafe(24),
                    "bundle": dict(bundle),
                    "identity_document": dict(identity),
                }
                result = await self.submit_agent_prekey_claim(command)
                published = self.agent_prekey_claims.get_published_bundle(one_id)
                if (published is None or published["bundle"] != dict(bundle)
                        or published["identity_document"] != dict(identity)):
                    raise P2PError("BFT finality was reported without the matching published prekey bundle")
                return {"one_id": one_id, "revision": bundle["revision"],
                        "published": True, "bft": result}
            except P2PError:
                raise
            except Exception as exc:
                raise P2PError("prekey publication rejected: " + str(exc)) from exc
        if message_type == "agent.prekey.get":
            self._require_bootstrap_ready()
            one_id = payload.get("one_id")
            if not isinstance(one_id, str) or not one_id:
                raise P2PError("prekey lookup requires ONE ID")
            try:
                await self.require_fresh_bft_state()
                current = self.registry.get_current(one_id)
                result = self.agent_prekey_claims.get_published_bundle(one_id)
                if result is not None and (not isinstance(current, Mapping)
                        or dict(current) != result.get("identity_document")):
                    raise P2PError("prekey bundle is not anchored to the current BFT identity revision")
                return {"result": result}
            except P2PError:
                raise
            except Exception as exc:
                raise P2PError("prekey lookup rejected: " + str(exc)) from exc
        if message_type == "agent.prekey.claim":
            self._require_bootstrap_ready()
            try:
                freshness = await self.require_fresh_bft_state()
                if not isinstance(freshness, Mapping) or freshness.get("fresh") is not True:
                    raise P2PError("prekey claim requires fresh BFT quorum state")
                one_id = payload.get("one_id")
                target = self.agent_prekey_claims.get_published_bundle(one_id) if isinstance(one_id, str) else None
                if target is None:
                    raise P2PError("target prekey bundle is unavailable")
                identity = target["identity_document"]
                current_target = self.registry.get_current(one_id)
                if not isinstance(current_target, Mapping) or dict(current_target) != identity:
                    raise P2PError("target prekey bundle is not current in BFT registry")
                requester = payload.get("requester_identity")
                if not isinstance(requester, Mapping) or not isinstance(requester.get("one_id"), str):
                    raise P2PError("prekey claim requires a signed requester ONE ID")
                current_requester = self.registry.get_current(requester["one_id"])
                if not isinstance(current_requester, Mapping) or dict(current_requester) != dict(requester):
                    raise P2PError("requester identity is not current in BFT registry")
                revision, key_id, claim_id = payload.get("revision"), payload.get("key_id"), payload.get("claim_id")
                if revision != target["bundle"]["revision"]:
                    raise P2PError("prekey claim targets a stale bundle revision")
                existing_claim = self.agent_prekey_claims.get_claim(one_id, revision, key_id)
                if key_id not in target.get("available_one_time_prekey_ids", []):
                    if (existing_claim is None or existing_claim.get("claim_id") != claim_id
                            or existing_claim.get("requester_one_id") != requester["one_id"]):
                        raise P2PError("one-time prekey is already consumed or unavailable in BFT state")
                command = {
                    "operation": "agent.prekey.claim",
                    "command_id": secrets.token_urlsafe(24),
                    "bundle": target["bundle"],
                    "identity_document": identity,
                    "requester_identity": dict(requester),
                    "revision": revision,
                    "key_id": key_id,
                    "claim_id": claim_id,
                    "request_signature": payload.get("request_signature"),
                }
                result = await self.submit_agent_prekey_claim(command)
                claim = self.agent_prekey_claims.get_claim(one_id, revision, key_id)
                if claim is None or claim["claim_id"] != claim_id:
                    raise P2PError("BFT finality was reported without the matching prekey claim")
                item = next(entry for entry in target["bundle"]["one_time_prekeys"]
                            if entry["key_id"] == key_id)
                return {"one_id": one_id, "revision": revision, "key_id": key_id,
                        "public_key": item["public_key"], "claimed": True,
                        "duplicate": self.agent_prekey_claims.command_result(
                            command["command_id"]) == "duplicate",
                        "bft": result}
            except P2PError:
                raise
            except Exception as exc:
                raise P2PError("BFT prekey claim rejected: " + str(exc)) from exc
        if message_type == "agent.delivery.streams":
            self._require_bootstrap_ready()
            one_id = payload.get("one_id")
            if not isinstance(one_id, str) or not one_id:
                raise P2PError("delivery stream discovery requires recipient ONE ID")
            try:
                await self.require_fresh_bft_state()
                identity = self.registry.get_current(one_id)
                from .one_id import verify_one_id
                if not isinstance(identity, Mapping) or not verify_one_id(
                        identity, expected_one_id=one_id):
                    raise P2PError("recipient ONE ID is not current in BFT registry")
                streams = self.agent_delivery.pending_streams(one_id)
                visible = []
                for item in streams:
                    stream_id = item.get("stream_id", "")
                    if not stream_id.startswith("private-chat|"):
                        continue
                    parts = stream_id.split("|")
                    if len(parts) != 5 or parts[2] != one_id or not parts[1].startswith("one:"):
                        continue
                    sender = self.registry.get_current(parts[1])
                    if isinstance(sender, Mapping) and verify_one_id(
                            sender, expected_one_id=parts[1]):
                        visible.append(item)
                return {"streams": visible}
            except P2PError:
                raise
            except Exception as exc:
                raise P2PError("delivery stream discovery failed: " + str(exc)) from exc
        if message_type == "agent.delivery.export":
            self._require_bootstrap_ready()
            one_id, stream_id = payload.get("one_id"), payload.get("stream_id")
            after, limit = payload.get("after_sequence", 0), payload.get("limit", 100)
            if not isinstance(one_id, str) or not isinstance(stream_id, str):
                raise P2PError("agent delivery export requires ONE ID and stream ID")
            if stream_id.startswith("private-chat|"):
                parts = stream_id.split("|")
                if len(parts) != 5 or parts[2] != one_id or not parts[1].startswith("one:"):
                    raise P2PError("private chat export stream is not bound to its recipient")
                sender_identity = self.registry.get_current(parts[1])
                recipient_identity = self.registry.get_current(one_id)
                if (not isinstance(sender_identity, Mapping)
                        or not isinstance(recipient_identity, Mapping)):
                    raise P2PError("private chat export requires current sender and recipient ONE IDs")
                try:
                    from .one_id import verify_one_id
                    if (not verify_one_id(sender_identity, expected_one_id=parts[1])
                            or not verify_one_id(recipient_identity, expected_one_id=one_id)):
                        raise P2PError("private chat export identity proof is invalid")
                    await self.require_fresh_bft_state()
                except Exception as exc:
                    raise P2PError("private chat export denied because BFT state is not fresh: " + str(exc)) from exc
            if stream_id.startswith("device-history:"):
                credential = payload.get("device_credential")
                identity = payload.get("identity_document")
                device_id = stream_id.split(":", 1)[1]
                current = self.registry.get_current(one_id)
                state = self.agent_device_registry.status(one_id, device_id)
                if (not isinstance(credential, Mapping) or not isinstance(identity, Mapping)
                        or current is None or dict(current) != dict(identity)
                        or state.get("status") != "active"
                        or state.get("credential") != dict(credential)
                        or credential.get("device_id") != device_id
                        or credential.get("one_id") != one_id):
                    raise P2PError("device history export requires the exact active BFT-certified device credential")
                try:
                    from .agent_double_ratchet import verify_device_credential
                    if not verify_device_credential(credential, identity):
                        raise P2PError("device history credential signature is invalid")
                    await self.require_fresh_bft_state()
                except Exception as exc:
                    raise P2PError("device history export denied because BFT state is not fresh: " + str(exc)) from exc
            try:
                return {"messages": self.agent_delivery.export_after(one_id, stream_id, after, limit)}
            except Exception as exc:
                raise P2PError("agent delivery export rejected: " + str(exc)) from exc
        if message_type == "agent.delivery.receive":
            self._require_bootstrap_ready()
            message = payload.get("message")
            try:
                await self.require_fresh_bft_state()
                one_id = message.get("one_id") if isinstance(message, Mapping) else None
                current = self.registry.get_current(one_id) if isinstance(one_id, str) else None
                envelope = message.get("payload") if isinstance(message, Mapping) else None
                if not isinstance(current, Mapping) or not isinstance(envelope, Mapping):
                    raise P2PError("message recipient must be a current BFT-registered ONE ID")
                if envelope.get("recipient_one_id") != one_id:
                    raise P2PError("encrypted message recipient does not match delivery inbox")
                return self.agent_delivery.receive(message)
            except P2PError:
                raise
            except Exception as exc:
                raise P2PError("durable message receive failed: " + str(exc)) from exc
        if message_type == "agent.delivery.import":
            self._require_bootstrap_ready()
            messages = payload.get("messages")
            try:
                return self.agent_delivery.import_batch(messages)
            except Exception as exc:
                raise P2PError("agent delivery import rejected: " + str(exc)) from exc
        if message_type == "media.put":
            self._require_bootstrap_ready()
            digest, encoded, mime = payload.get("sha256"), payload.get("data"), payload.get("mime")
            if not isinstance(encoded, str) or len(encoded) > 720000:
                raise P2PError("media replica payload is invalid or too large")
            try:
                raw=base64.urlsafe_b64decode(encoded + "=" * ((4-len(encoded)%4)%4))
                result=self.media_store.import_replica(digest,raw,mime)
                return {"stored":True,"sha256":result["sha256"],"size":result["size"]}
            except Exception as exc:
                raise P2PError("media replica rejected: "+str(exc)) from exc
        if message_type == "media.get":
            self._require_bootstrap_ready()
            item=self.media_store.get(payload.get("sha256"))
            if item is None:
                return {"found":False}
            raw,mime=item
            return {"found":True,"mime":mime,"data":base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")}
        if message_type == "ping":
            return {"node_id": self.node_id, "protocol_version": PROTOCOL_VERSION}
        if message_type == "network.discovery.get":
            self._require_bootstrap_ready()
            return {"nodes": list(self.discovery_records)}
        if message_type == "consensus.tip.get":
            self._require_bootstrap_ready()
            if self.certificate_store is None:
                raise P2PError("commit-certificate archive is not configured")
            try:
                certificate = self.certificate_store.latest_finalized_certificate()
                verify_commit_certificate_for_members(certificate, self.consensus_engine.members)
                tip = {"epoch": certificate["epoch"], "height": certificate["height"],
                       "value_hash": certificate["value_hash"]}
                return {"tip": tip, "certificate": certificate,
                        "epoch_history": self._verified_epoch_history_commitment(self.consensus_engine.members)}
            except Exception as exc:
                raise P2PError("finalized BFT tip is unavailable: " + str(exc)) from exc
        if message_type == "genesis.finalized.get":
            if self.genesis_finalization_store is None:
                raise P2PError("Genesis finalization store is not configured")
            return {"finalized": self.genesis_finalization_store.get_finalized()}
        if message_type == "state.attestation.get":
            self._require_bootstrap_ready()
            if self.state_attestation_provider is None:
                raise P2PError("multi-source state attestation provider is not configured")
            epoch, height = payload.get("epoch"), payload.get("height")
            if (isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0
                    or isinstance(height, bool) or not isinstance(height, int) or height < 0):
                raise P2PError("state attestation requires non-negative epoch and height")
            result = self.state_attestation_provider(epoch, height)
            if hasattr(result, "__await__"):
                result = await result
            if not isinstance(result, Mapping):
                raise P2PError("state attestation provider returned a non-object")
            return {"attestation": dict(result)}
        if message_type == "treasury.snapshot.get":
            self._require_bootstrap_ready()
            self._require_treasury_integrity()
            if self.treasury_integrity_monitor is None or not self.treasury_integrity_monitor.healthy:
                raise P2PError("snapshot serving requires a healthy continuous Treasury integrity monitor")
            if self.treasury_snapshot_path is None or not self.treasury_snapshot_path.is_file():
                raise P2PError("this peer has no published Treasury snapshot")
            offset, chunk_size = payload.get("offset", 0), payload.get("chunk_size", 512 * 1024)
            if (isinstance(offset, bool) or not isinstance(offset, int) or offset < 0
                    or isinstance(chunk_size, bool) or not isinstance(chunk_size, int)
                    or not 1 <= chunk_size <= 512 * 1024):
                raise P2PError("invalid Treasury snapshot chunk request")
            try:
                raw = self.treasury_snapshot_path.read_bytes()
            except OSError as exc:
                raise P2PError("Treasury snapshot is unavailable") from exc
            if len(raw) > 256 * 1024 * 1024 or offset > len(raw):
                raise P2PError("Treasury snapshot exceeds transfer policy or offset is invalid")
            chunk = raw[offset:offset + chunk_size]
            return {"offset": offset, "total_size": len(raw),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "data": base64.urlsafe_b64encode(chunk).rstrip(b"=").decode("ascii"),
                    "eof": offset + len(chunk) >= len(raw)}
        if message_type == "treasury.recovery.history.get":
            self._require_bootstrap_ready()
            if self.certificate_store is None or self.consensus_engine is None:
                raise P2PError("BFT certificate archive is not configured")
            epoch, start, limit = payload.get("epoch"), payload.get("start_height"), payload.get("limit", 100)
            if (isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0
                    or isinstance(start, bool) or not isinstance(start, int) or start < 0
                    or isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100):
                raise P2PError("invalid Treasury recovery history range")
            try:
                members = (self.consensus_engine.members if self.epoch_store is None
                           and epoch == self.consensus_engine.members.epoch
                           else self._verified_validator_set_for_epoch(epoch))
                tip = self.certificate_store.epoch_tip_height(epoch)
                certificates = self.certificate_store.export_epoch_range(
                    epoch, start, limit, members)
            except Exception as exc:
                raise P2PError("historical BFT certificate export rejected: " + str(exc)) from exc
            return {"epoch": epoch, "start_height": start, "tip_height": tip,
                    "certificates": certificates}
        if message_type == "treasury.replica.attestation.get":
            self._require_bootstrap_ready()
            if self.treasury_ledger is None or self.consensus_engine is None:
                raise P2PError("Treasury Ledger and BFT engine are required for replica attestation")
            provider = self.treasury_replica_attestation_provider
            if provider is None:
                raise P2PError("Treasury replica attestation provider is not configured")
            epoch, height, nonce = payload.get("epoch"), payload.get("height"), payload.get("nonce")
            if (isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0
                    or isinstance(height, bool) or not isinstance(height, int) or height < 0
                    or not isinstance(nonce, str) or not 16 <= len(nonce) <= 256):
                raise P2PError("Treasury replica attestation requires valid epoch, height and fresh nonce")
            if (self.consensus_engine.members.epoch != epoch or self.certificate_store is None
                    or self.certificate_store.next_missing_height() - 1 < height):
                raise P2PError("Treasury replica is not finalized through the requested BFT position")
            result = provider(epoch, height, nonce)
            if hasattr(result, "__await__"):
                result = await result
            if not isinstance(result, Mapping):
                raise P2PError("Treasury replica attestation provider returned a non-object")
            attestation = dict(result)
            if (attestation.get("validator_id") != getattr(self.consensus_engine, "validator_id", None)
                    or attestation.get("epoch") != epoch or attestation.get("height") != height
                    or attestation.get("nonce") != nonce
                    or attestation.get("ledger_id") != self.treasury_ledger.ledger_id):
                raise P2PError("Treasury replica provider returned evidence for another validator or scope")
            return {"attestation": attestation}
        if message_type == "validator.independence.get":
            self._require_bootstrap_ready()
            if self.independence_evidence_provider is None:
                raise P2PError("validator independence evidence provider is not configured")
            epoch, height = payload.get("epoch"), payload.get("height")
            validator_ids = payload.get("validator_ids")
            if (isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0
                    or isinstance(height, bool) or not isinstance(height, int) or height < 0
                    or not isinstance(validator_ids, list) or not validator_ids
                    or len(validator_ids) > 256
                    or any(not isinstance(item, str) or not item for item in validator_ids)
                    or len(set(validator_ids)) != len(validator_ids)):
                raise P2PError("validator.independence.get requires valid coordinates and distinct validator IDs")
            result = self.independence_evidence_provider(epoch, height, validator_ids)
            if hasattr(result, "__await__"):
                result = await result
            if (not isinstance(result, Mapping) or set(result) != {"profiles", "signals"}
                    or not isinstance(result["profiles"], Mapping)
                    or not isinstance(result["signals"], list)):
                raise P2PError("independence evidence provider returned an invalid bundle")
            return {"independence_evidence": dict(result)}
        if message_type == "agent.admission.get":
            self._require_bootstrap_ready()
            if self.agent_admission_registry is None:
                raise P2PError("BFT Agent Identity Admission Registry is not configured")
            one_id = payload.get("one_id")
            if not isinstance(one_id, str) or not one_id or len(one_id) > 256:
                raise P2PError("agent.admission.get requires a valid one_id")
            return self.agent_admission_registry.status(one_id)
        if message_type == "identity.get":
            one_id = payload.get("one_id")
            if not isinstance(one_id, str):
                raise P2PError("identity.get requires one_id")
            return {"document": self.registry.get_current(one_id)}
        if message_type == "identity.publish":
            self._require_bootstrap_ready()
            if self.consensus_engine is not None:
                raise P2PError("direct identity.publish is disabled when BFT is configured; submit a consensus command")
            document = payload.get("document")
            if not isinstance(document, Mapping):
                raise P2PError("identity.publish requires document")
            if self.registry.get_current(document.get("one_id", "")) is None:
                self.registry.register_genesis(document)
            else:
                self.registry.commit_transition(document, request_id=payload.get("request_id"))
            return {"one_id": document["one_id"], "revision": document["revision"], "accepted": True}
        if message_type == "recovery.request":
            self._require_bootstrap_ready()
            if self.guardian is None:
                raise P2PError("this node is not configured as a guardian")
            previous, request = payload.get("previous_document"), payload.get("request")
            if not isinstance(previous, Mapping) or not isinstance(request, Mapping):
                raise P2PError("recovery.request requires previous_document and request")
            return {"approval": self.guardian.approve(previous, request)}
        if message_type == "recovery.approval":
            self._require_bootstrap_ready()
            approval = payload.get("approval")
            if not isinstance(approval, Mapping):
                raise P2PError("recovery.approval requires approval")
            return {"relayed": True, "guardian_id": approval.get("guardian_id")}
        if message_type == "consensus.propose":
            if self.consensus_engine is None:
                raise P2PError("this node has no BFT consensus engine configured")
            height, value = payload.get("height"), payload.get("value")
            genesis_bootstrap_proposal = (
                self.genesis_finalization_store is not None
                and not self.genesis_finalization_store.is_finalized
                and height == 0 and isinstance(value, Mapping)
                and value.get("operation") == "network.genesis"
            )
            if not genesis_bootstrap_proposal:
                self._require_bootstrap_ready()
            if isinstance(height, bool) or not isinstance(height, int) or height < 0:
                raise P2PError("consensus.propose requires a non-negative height")
            if self.validator_retired:
                raise P2PError("this node is no longer a validator in the active epoch")
            if not isinstance(value, Mapping) or value.get("operation") not in {
                    "identity.genesis", "identity.transition", "validator.epoch_transition",
                    "governance.decision", "governance.ruleset.activate", "treasury.ledger_event",
                    "treasury.snapshot.checkpoint", "network.genesis",
                    "identity.device.enroll", "identity.device.revoke", "identity.session.create",
                    "identity.session.revoke", "identity.session.nonce.consume", "network.node.admit",
                    "agent.prekey.publish", "agent.prekey.claim"}:
                raise P2PError("unsupported consensus command")
            if value.get("operation") in {"identity.device.enroll", "identity.device.revoke"}:
                try:
                    self.agent_device_registry.validate_consensus_command(
                        self.consensus_engine.members.epoch, height, value, value_digest(value))
                except Exception as exc:
                    raise P2PError("ONE ID device command rejected before BFT proposal: " + str(exc)) from exc
            if value.get("operation") in self.identity_session_registry.OPERATIONS:
                try:
                    self.identity_session_registry.validate_consensus_command(
                        self.consensus_engine.members.epoch, height, value, value_digest(value))
                except Exception as exc:
                    raise P2PError("ONE ID session command rejected before BFT proposal: " + str(exc)) from exc
            if value.get("operation") == "network.node.admit":
                if self.network_node_registry is None:
                    raise P2PError("BFT Network Node Admission Registry is not configured")
                try:
                    self.network_node_registry.validate_consensus_command(
                        self.consensus_engine.members.epoch, height, value, value_digest(value))
                except Exception as exc:
                    raise P2PError("network node admission rejected before BFT proposal: " + str(exc)) from exc
            if value.get("operation") == "governance.ruleset.activate":
                if self.rules_engine is None:
                    raise P2PError("Constitutional Rules Engine is not configured")
                try:
                    self.rules_engine.require_bootstrap_verified()
                    self.rules_engine.verify_command(value)
                except Exception as exc:
                    raise P2PError("ruleset activation rejected before BFT proposal: " + str(exc)) from exc
            if value.get("operation") == "treasury.ledger_event":
                self._require_treasury_integrity()
                if self.treasury_ledger is None:
                    raise P2PError("Treasury Ledger is not configured on this node")
                try:
                    self.treasury_ledger.validate_consensus_command(
                        self.consensus_engine.members.epoch, height, value, value_digest(value))
                except Exception as exc:
                    raise P2PError("Treasury command rejected before BFT proposal: " + str(exc)) from exc
            if value.get("operation") == "treasury.snapshot.checkpoint":
                self._require_treasury_integrity()
                if self.treasury_ledger is None:
                    raise P2PError("Treasury Ledger is not configured on this node")
                try:
                    self.treasury_ledger.validate_snapshot_checkpoint(
                        self.consensus_engine.members.epoch, height, value, value_digest(value))
                except Exception as exc:
                    raise P2PError("Treasury snapshot checkpoint rejected before BFT proposal: " + str(exc)) from exc
            if value.get("operation") == "governance.decision":
                if self.decision_ledger is None:
                    raise P2PError("constitutional decision ledger is not configured")
                try:
                    self._require_ruleset_ready()
                    self.decision_ledger.verify_command(value)
                except DecisionLedgerError as exc:
                    raise P2PError("governance decision rejected before BFT proposal: " + str(exc)) from exc
            if value.get("operation") == "validator.epoch_transition":
                if self.epoch_store is None:
                    raise P2PError("validator epoch transition store is not configured")
                target = self.epoch_store.latest_set.epoch + 1
                chain = self.epoch_store.export_chain()
                index = target - self.epoch_store.genesis_set.epoch - 1
                if index < 0 or index >= len(chain):
                    raise P2PError("transition certificate must be stored before its BFT anchor")
                transition = chain[index]["transition"]
                if (transition["from_epoch"] != self.consensus_engine.members.epoch
                        or height != transition["activation_height"] - 1
                        or value.get("transition_hash") != transition_hash(transition)):
                    raise P2PError("BFT anchor must commit the exact transition hash at activation_height - 1")
            if self.consensus_engine.validator_id != self.consensus_engine.leader(self.consensus_engine._state(height)["view"]):
                raise P2PError("proposal must be submitted to the current BFT leader")
            outbound = self.consensus_engine.propose(height, value)
            for item in outbound:
                if self.consensus_peers:
                    await self.broadcast(self.consensus_peers, "consensus.message", {"message": item})
            return {"accepted": True, "outbound_count": len(outbound)}
        if message_type == "consensus.message":
            genesis_bootstrap_message = (
                self.genesis_finalization_store is not None
                and not self.genesis_finalization_store.is_finalized
            )
            if not genesis_bootstrap_message:
                self._require_bootstrap_ready()
            if self.consensus_engine is None or self.validator_retired:
                raise P2PError("this node is not an active BFT validator")
            message = payload.get("message")
            if not isinstance(message, Mapping):
                raise P2PError("consensus.message requires a signed message")
            outbound = self.consensus_engine.receive(message)
            if outbound and self.consensus_peers:
                await self.broadcast(self.consensus_peers, "consensus.message",
                                     {"message": outbound[0]})
                for item in outbound[1:]:
                    await self.broadcast(self.consensus_peers, "consensus.message",
                                         {"message": item})
            return {"accepted": True, "outbound_count": len(outbound)}
        if message_type == "consensus.sync.request":
            if self.certificate_store is None:
                raise P2PError("this node has no BFT certificate archive configured")
            start, limit = payload.get("start_height"), payload.get("limit", 100)
            if isinstance(start, bool) or not isinstance(start, int) or start < 0:
                raise P2PError("sync request requires a non-negative start_height")
            if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
                raise P2PError("sync limit must be between 1 and 100")
            certificates = self.certificate_store.export_range(start, limit)
            return {"certificates": certificates, "epoch": self.consensus_engine.members.epoch}
        if message_type == "consensus.epoch.get":
            if self.epoch_store is None:
                raise P2PError("validator epoch store is not configured")
            return {"anchored_transitions": self.epoch_store.export_anchored_chain()}
        if message_type == "consensus.epoch.publish":
            self._require_bootstrap_ready()
            if self.epoch_store is None or self.consensus_engine is None:
                raise P2PError("validator epoch transition is not configured")
            transition_certificate = payload.get("transition_certificate")
            anchor_certificate = payload.get("commit_certificate")
            if not isinstance(transition_certificate, Mapping) or not isinstance(anchor_certificate, Mapping):
                raise P2PError("epoch publish requires transition and BFT commit certificates")
            try:
                transition = transition_certificate["transition"]
                governance_bundle = payload.get("governance_bundle")
                if self.governance_store is not None and not self._bootstrap_in_progress:
                    if not isinstance(governance_bundle, Mapping):
                        raise P2PError("constitutional governance authorization is required")
                    self.governance_store.verify_governed_validator_transition(governance_bundle, transition)
                old_set = self.epoch_store.validator_set_for_epoch(transition["from_epoch"])
                verify_commit_certificate_for_members(anchor_certificate, old_set)
                if (anchor_certificate.get("epoch") != transition["from_epoch"]
                        or anchor_certificate.get("height") != transition["activation_height"] - 1
                        or anchor_certificate.get("value") != {
                            "operation": "validator.epoch_transition",
                            "transition_hash": transition_hash(transition)}):
                    raise P2PError("BFT commit certificate does not anchor this epoch transition")
                self.epoch_store.add(transition_certificate)
                self.epoch_store.record_commit_anchor(transition["to_epoch"], anchor_certificate, old_set)
                if isinstance(governance_bundle, Mapping):
                    self.epoch_store.record_governance_authorization(transition["to_epoch"], governance_bundle)
                if anchor_certificate["epoch"] == self.consensus_engine.members.epoch:
                    self.certificate_store.import_and_apply(anchor_certificate)
                self.activate_verified_validator_epoch(self.epoch_store.validator_set_for_epoch(transition["to_epoch"]))
            except (EpochTransitionError, CommitCertificateError, GovernanceError, IndexError) as exc:
                raise P2PError("epoch transition rejected: " + str(exc)) from exc
            return {"accepted": True, "to_epoch": transition["to_epoch"]}
        if message_type == "ruleset.history.get":
            if self.rules_engine is None or self.epoch_store is None or self.certificate_store is None:
                raise P2PError("ruleset history export requires Rules Engine, validator epoch history and BFT certificate archive")
            after_revision = payload.get("after_revision", 1)
            limit = payload.get("limit", 20)
            if (isinstance(after_revision, bool) or not isinstance(after_revision, int)
                    or after_revision < 1 or isinstance(limit, bool)
                    or not isinstance(limit, int) or not 1 <= limit <= 25):
                raise P2PError("invalid ruleset history pagination request")
            try:
                history = self.rules_engine.history()
                if after_revision > history[-1]["revision"]:
                    raise P2PError("requested ruleset history cursor is ahead of this node")
                page_records = [record for record in history[1:] if record["revision"] > after_revision]
                selected = page_records[:limit]
                activations = []
                with sqlite3.connect(self.certificate_db) as db:
                    for record in selected:
                        row = db.execute(
                            "SELECT certificate_json FROM commit_certificates WHERE epoch=? AND height=?",
                            (record["activation_epoch"], record["activation_height"])).fetchone()
                        if row is None:
                            raise P2PError("missing BFT commit certificate for ruleset revision " + str(record["revision"]))
                        certificate = json.loads(row[0])
                        members = self._verified_validator_set_for_epoch(record["activation_epoch"])
                        verify_commit_certificate_for_members(certificate, members)
                        command = certificate.get("value")
                        if (certificate["epoch"] != record["activation_epoch"]
                                or certificate["height"] != record["activation_height"]
                                or not isinstance(command, Mapping)
                                or command.get("operation") != ACTIVATION_OPERATION
                                or command.get("ruleset_hash") != record["ruleset_hash"]
                                or command.get("previous_ruleset_hash") != record["previous_ruleset_hash"]
                                or command.get("ruleset") != record["ruleset"]):
                            raise P2PError("archived BFT certificate conflicts with ruleset history")
                        if record["activation_command"] is not None and record["activation_command"] != command:
                            raise P2PError("persisted activation command conflicts with BFT certificate")
                        activations.append({"epoch": record["activation_epoch"],
                                            "height": record["activation_height"],
                                            "commit_certificate": certificate})
                package = {
                    "protocol": "ocw-ruleset-history", "protocol_version": "0.1.0",
                    "genesis_hash": history[0]["ruleset_hash"],
                    "start_revision": after_revision,
                    "head_revision": history[-1]["revision"],
                    "head_hash": history[-1]["ruleset_hash"],
                    "has_more": len(page_records) > limit,
                    "activations": activations,
                }
                if len(rfc8785.dumps(package)) > MAX_FRAME_BYTES - 4096:
                    raise P2PError("ruleset history exceeds one-frame limit; chunked transfer is required")
                return package
            except P2PError:
                raise
            except Exception as exc:
                raise P2PError("cannot export independently verifiable ruleset history: " + str(exc)) from exc
        if message_type == "governance.finalized.get":
            if self.decision_ledger is None:
                raise P2PError("constitutional decision ledger is not configured")
            proposal_id = payload.get("proposal_id")
            if not isinstance(proposal_id, str):
                raise P2PError("governance.finalized.get requires proposal_id")
            finalized = self.decision_ledger.get(proposal_id)
            if finalized is None:
                return {"finalized": None, "commit_certificate": None}
            if self.certificate_store is None:
                raise P2PError("BFT commit certificate archive is not configured")
            certificates = self.certificate_store.export_range(finalized["height"], 1)
            certificate = next((item for item in certificates
                                if item["epoch"] == finalized["epoch"]
                                and item["height"] == finalized["height"]), None)
            if certificate is None:
                raise P2PError("finalized decision has no archived commit certificate")
            return {"finalized": finalized, "commit_certificate": certificate}
        if message_type == "governance.consensus.state.get":
            self._require_bootstrap_ready()
            if self.governance_recovery is None or self.certificate_store is None or self.consensus_engine is None:
                raise P2PError("BFT Governance recovery is not configured")
            commitment = self.governance_recovery.state_commitment()
            return {**commitment, "epoch": self.consensus_engine.members.epoch,
                    "tip_height": self.certificate_store.next_missing_height() - 1}
        if message_type == "governance.sync":
            if self.governance_store is None:
                raise P2PError("this node has no governance store configured")
            limit, offset = payload.get("limit", 100), payload.get("offset", 0)
            if (isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100
                    or isinstance(offset, bool) or not isinstance(offset, int) or offset < 0):
                raise P2PError("invalid governance pagination request")
            return {"proposals": self.governance_store.export_proposals(limit, offset),
                    "offset": offset, "limit": limit,
                    "total_count": self.governance_store.proposal_count(),
                    "state_hash": self.governance_store.state_hash()}
        if message_type == "governance.proposal.publish":
            self._require_bootstrap_ready()
            if self.governance_store is None:
                raise P2PError("this node has no governance store configured")
            bundle = payload.get("bundle")
            if not isinstance(bundle, Mapping):
                raise P2PError("governance proposal publish requires a bundle")
            try:
                accepted = self.governance_store.import_proposal_bundle(bundle)
            except GovernanceError as exc:
                raise P2PError("governance bundle rejected: " + str(exc)) from exc
            return {"accepted": True, "new_proposal": accepted,
                    "proposal_id": bundle["proposal"]["proposal_id"]}
        if message_type == "consensus.checkpoint.get":
            if self.checkpoint_manager is None:
                raise P2PError("this node has no checkpoint manager configured")
            epoch, height = payload.get("epoch"), payload.get("height")
            if epoch != self.consensus_engine.members.epoch or isinstance(height, bool) or not isinstance(height, int) or height < 0:
                raise P2PError("invalid checkpoint request")
            try:
                package = self.checkpoint_manager.get_package(epoch, height)
            except CheckpointError as exc:
                raise P2PError("checkpoint unavailable: " + str(exc)) from exc
            return {"package": package}
        raise P2PError("unsupported P2P message")

    async def request(self, peer_id: str, host: str, port: int,
                      message_type: str, payload: Mapping[str, Any], timeout: float = 10):
        if peer_id not in self.trusted_peers:
            raise P2PError("target peer is not in the local trust pinset")
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=self.client_ssl_context,
                server_hostname=(host if self.client_ssl_context and self.client_ssl_context.check_hostname else None)), timeout=timeout)
        try:
            envelope = create_envelope(self.private_key, message_type, payload)
            await self._write_frame(writer, envelope)
            response = await asyncio.wait_for(self._read_frame(reader), timeout=timeout)
            verify_envelope(response, self.trusted_peers)
            if response["sender"] != peer_id:
                raise P2PError("response was signed by a different peer than the requested destination")
            result = response["payload"]
            if result.get("ok") is not True:
                raise P2PError("peer rejected request: " + str(result.get("message", "error")))
            if result.get("in_reply_to") != envelope["message_id"]:
                raise P2PError("response does not match request")
            return result.get("result", {})
        finally:
            writer.close()
            await writer.wait_closed()

    async def synchronize_one_id_history_from_peer(self, peer_id: str, host: str, port: int,
                                                     limit: int = 100) -> dict[str, Any]:
        """Recover ONE ID registry history across every certified validator epoch."""
        self._require_bootstrap_ready()
        if self.consensus_engine is None or self.certificate_store is None or self.registry is None:
            raise P2PError("ONE ID history recovery requires BFT, certificate archive and registry")
        if self.epoch_store is None:
            raise P2PError("cross-epoch ONE ID recovery requires a trusted genesis epoch store")
        from .one_id_recovery import OneIDHistoryRecovery, OneIDHistoryRecoveryError
        recovery = OneIDHistoryRecovery(
            self.certificate_store, self.epoch_store, self.registry, self.governance_store)
        sources = []
        for validator_id, address in self.consensus_peers.items():
            public_key = self.consensus_engine.members.validators.get(validator_id)
            if (public_key is None or not isinstance(address, (tuple, list)) or len(address) != 2):
                continue
            pinned_id = node_id_for_key(public_key)
            if pinned_id == self.node_id or pinned_id not in self.trusted_peers:
                continue
            sources.append((pinned_id, address[0], address[1]))
        if peer_id in self.trusted_peers and not any(item[0] == peer_id for item in sources):
            sources.append((peer_id, host, port))
        try:
            return await recovery.synchronize_from_peers(
                self, sources, quorum=self.consensus_engine.members.quorum_size, limit=limit)
        except OneIDHistoryRecoveryError as exc:
            raise P2PError(str(exc)) from exc

    async def synchronize_one_id_from_peer(self, peer_id: str, host: str, port: int,
                                               limit: int = 100) -> dict[str, Any]:
        """Catch up this replica from a pinned peer using contiguous BFT commit certificates.

        The certificate archive verifies quorum signatures before import. Registry
        application is transactional per finalized command and rejects revision gaps,
        stale transitions, replayed recovery requests and conflicting consensus slots.
        """
        self._require_bootstrap_ready()
        if self.consensus_engine is None or self.certificate_store is None or self.registry is None:
            raise P2PError("ONE ID BFT synchronization requires consensus, certificate archive and registry")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise P2PError("ONE ID synchronization limit must be between 1 and 100")
        if self.epoch_store is not None:
            return await self.synchronize_one_id_history_from_peer(
                peer_id, host, port, limit=limit)
        total_applied = 0
        total_imported = 0
        for _ in range(100):
            before = self.certificate_store.next_missing_height()
            try:
                imported = await async_sync_from_peer(
                    self.certificate_store, self, peer_id, host, port, limit=limit)
            except (CommitCertificateError, P2PError) as exc:
                raise P2PError("certified ONE ID history synchronization rejected: " + str(exc)) from exc
            after = self.certificate_store.next_missing_height()
            total_applied += imported
            total_imported += max(0, after - before)
            if after == before or after - before < limit:
                return {
                    "peer_id": peer_id,
                    "epoch": self.consensus_engine.members.epoch,
                    "start_height": before,
                    "next_missing_height": after,
                    "certificates_imported": total_imported,
                    "commands_applied": total_applied,
                    "complete": True,
                }
        raise P2PError("ONE ID synchronization exceeded the 100-page safety bound")

    async def synchronize_governance_from_peer(self, peer_id: str, host: str, port: int,
                                               limit: int = 100) -> dict[str, Any]:
        """Recover BFT-finalized Governance history from a pinned peer."""
        self._require_bootstrap_ready()
        if self.governance_recovery is None:
            raise P2PError("BFT Governance recovery is not configured")
        try:
            return await self.governance_recovery.synchronize_from_peer(
                self, peer_id, host, port, limit=limit)
        except GovernanceRecoveryError as exc:
            raise P2PError(str(exc)) from exc

    async def submit_identity_session_command(self, command: Mapping[str, Any],
                                               finality_timeout: float = 30.0) -> dict[str, Any]:
        """Commit a browser-session mutation through the active BFT validator quorum."""
        if self.consensus_engine is None or self.certificate_store is None:
            raise P2PError("BFT identity session registry is not available")
        if not isinstance(command, Mapping) or command.get("operation") not in self.identity_session_registry.OPERATIONS:
            raise P2PError("unsupported BFT identity session command")
        if (isinstance(finality_timeout, bool) or not isinstance(finality_timeout, (int, float))
                or not 1 <= finality_timeout <= 120):
            raise P2PError("finality_timeout must be between 1 and 120 seconds")
        self._require_bootstrap_ready()
        freshness = await self.require_fresh_bft_state()
        if not isinstance(freshness, Mapping) or freshness.get("fresh") is not True:
            raise P2PError("identity session mutation requires a fresh authenticated BFT quorum")
        height = self.certificate_store.next_missing_height()
        digest = value_digest(dict(command))
        self.identity_session_registry.validate_consensus_command(
            self.consensus_engine.members.epoch, height, command, digest)
        leader_id = self.consensus_engine.leader(
            self.consensus_engine._state(height)["view"])
        if not self.validator_retired and leader_id == self.consensus_engine.validator_id:
            outbound = self.consensus_engine.propose(height, dict(command))
            for item in outbound:
                if self.consensus_peers:
                    await self.broadcast(self.consensus_peers, "consensus.message", {"message": item})
        else:
            if leader_id not in self.consensus_peers:
                raise P2PError("current BFT leader is not configured as a consensus peer")
            peer_id = node_id_for_key(self.consensus_engine.members.validators[leader_id])
            if peer_id not in self.trusted_peers:
                raise P2PError("current BFT leader P2P identity is not pinned")
            host, port = self.consensus_peers[leader_id]
            await self.request(peer_id, host, port, "consensus.propose",
                               {"height": height, "value": dict(command)})
        deadline = asyncio.get_running_loop().time() + float(finality_timeout)
        while asyncio.get_running_loop().time() < deadline:
            if self.identity_session_registry.command_applied(command["command_id"]):
                certificates = self.certificate_store.export_range(height, 1)
                certificate = next((item for item in certificates
                                    if item.get("height") == height
                                    and item.get("value") == dict(command)), None)
                if certificate is None:
                    raise P2PError("session registry changed without its matching BFT commit certificate")
                return {
                    "status": "finalized",
                    "epoch": certificate["epoch"],
                    "height": certificate["height"],
                    "value_hash": certificate["value_hash"],
                    "certificate": certificate,
                }
            await asyncio.sleep(0.1)
        raise P2PError("BFT identity session command finality was not observed before timeout")

    async def replicate_media_blob(self, digest: str, data: bytes, mime: str,
                                   required_replicas: int = 2) -> dict:
        """Replicate an immutable image to pinned validator peers over authenticated P2P."""
        if len(data) > 524288 or hashlib.sha256(data).hexdigest() != digest:
            raise P2PError("media blob size or content hash is invalid")
        if isinstance(required_replicas,bool) or not isinstance(required_replicas,int) or required_replicas<1:
            raise P2PError("required media replica count is invalid")
        encoded=base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")
        acknowledgements=[]
        failures=[]
        for validator_id,(host,port) in self.consensus_peers.items():
            public=self.consensus_engine.members.validators.get(validator_id)
            if public is None:
                continue
            peer_id=node_id_for_key(public)
            if peer_id not in self.trusted_peers:
                continue
            try:
                result=await self.request(peer_id,host,port,"media.put",
                                          {"sha256":digest,"mime":mime,"data":encoded},timeout=15)
                if result.get("stored") is True and result.get("sha256")==digest:
                    acknowledgements.append(peer_id)
            except Exception as exc:
                failures.append(type(exc).__name__)
        if len(acknowledgements)+1 < required_replicas:
            raise P2PError("media replication quorum not reached; local copy retained")
        return {"sha256":digest,"replicas":1+len(acknowledgements),
                "replica_nodes":sorted(acknowledgements),"required_replicas":required_replicas,
                "failed_peers":len(failures)}

    async def submit_social_content_command(self, command: Mapping[str, Any],
                                            finality_timeout: float = 30.0) -> dict[str, Any]:
        """Submit a signed social event and return only after its exact BFT commit is applied."""
        if self.consensus_engine is None or self.certificate_store is None:
            raise P2PError("BFT social content is not available")
        if not isinstance(command, Mapping) or command.get("operation") not in self.social_content_registry.OPERATIONS:
            raise P2PError("unsupported BFT social content command")
        if (isinstance(finality_timeout, bool) or not isinstance(finality_timeout, (int,float))
                or not 1 <= finality_timeout <= 120):
            raise P2PError("finality_timeout must be between 1 and 120 seconds")
        self._require_bootstrap_ready()
        freshness=await self.require_fresh_bft_state()
        if not isinstance(freshness,Mapping) or freshness.get("fresh") is not True:
            raise P2PError("social mutation requires a fresh authenticated BFT quorum")
        height=self.certificate_store.next_missing_height()
        digest=value_digest(dict(command))
        self.social_content_registry.validate_consensus_command(
            self.consensus_engine.members.epoch,height,command,digest)
        leader_id=self.consensus_engine.leader(self.consensus_engine._state(height)["view"])
        if not self.validator_retired and leader_id==self.consensus_engine.validator_id:
            outbound=self.consensus_engine.propose(height,dict(command))
            for item in outbound:
                if self.consensus_peers:
                    await self.broadcast(self.consensus_peers,"consensus.message",{"message":item})
        else:
            if leader_id not in self.consensus_peers:
                raise P2PError("current BFT leader is not configured as a consensus peer")
            peer_id=node_id_for_key(self.consensus_engine.members.validators[leader_id])
            if peer_id not in self.trusted_peers:
                raise P2PError("current BFT leader P2P identity is not pinned")
            host,port=self.consensus_peers[leader_id]
            await self.request(peer_id,host,port,"consensus.propose",
                               {"height":height,"value":dict(command)})
        deadline=asyncio.get_running_loop().time()+float(finality_timeout)
        event=command["event"]
        event_kind=self.social_content_registry.OPERATIONS[command["operation"]][0]
        event_id=event.get({"post":"post_id","repost":"repost_id","profile":"author_one_id",
                            "community_create":"community_id","community_member":"membership_id",
                            "community_post":"post_id"}[event_kind])
        if event_kind=="profile":
            event_id=f"{event_id}:profile:{event['revision']}"
        while asyncio.get_running_loop().time()<deadline:
            stored=self.social_content_registry.get_event(event_id)
            if stored is not None and stored["commit"]["height"]==height:
                certs=self.certificate_store.export_range(height,1)
                certificate=next((item for item in certs if item.get("height")==height
                                  and item.get("value")==dict(command)),None)
                if certificate is None:
                    raise P2PError("social projection changed without its matching BFT commit certificate")
                return {"status":"finalized","event_id":event_id,"epoch":certificate["epoch"],
                        "height":height,"value_hash":certificate["value_hash"],
                        "certificate":certificate}
            await asyncio.sleep(0.1)
        raise P2PError("social event was proposed but BFT finality was not observed")

    async def submit_agent_prekey_claim(self, command: Mapping[str, Any],
                                         finality_timeout: float = 30.0) -> dict[str, Any]:
        """Submit a prekey publication or claim and wait for BFT commit finality."""
        if self.consensus_engine is None or self.certificate_store is None:
            raise P2PError("BFT prekey directory is not available")
        if not isinstance(command, Mapping) or command.get("operation") not in self.agent_prekey_claims.OPERATIONS:
            raise P2PError("unsupported BFT prekey command")
        if (isinstance(finality_timeout, bool) or not isinstance(finality_timeout, (int, float))
                or not 1 <= finality_timeout <= 120):
            raise P2PError("finality_timeout must be between 1 and 120 seconds")
        self._require_bootstrap_ready()
        freshness = await self.require_fresh_bft_state()
        if not isinstance(freshness, Mapping) or freshness.get("fresh") is not True:
            raise P2PError("prekey mutation requires a fresh authenticated BFT quorum")
        height = self.certificate_store.next_missing_height()
        digest = value_digest(dict(command))
        self.agent_prekey_claims.validate_consensus_command(
            self.consensus_engine.members.epoch, height, command, digest)
        leader_id = self.consensus_engine.leader(self.consensus_engine._state(height)["view"])
        if not self.validator_retired and leader_id == self.consensus_engine.validator_id:
            outbound = self.consensus_engine.propose(height, dict(command))
            for item in outbound:
                if self.consensus_peers:
                    await self.broadcast(self.consensus_peers, "consensus.message", {"message": item})
        else:
            if leader_id not in self.consensus_peers:
                raise P2PError("current BFT leader is not configured as a consensus peer")
            peer_id = node_id_for_key(self.consensus_engine.members.validators[leader_id])
            if peer_id not in self.trusted_peers:
                raise P2PError("current BFT leader P2P identity is not pinned")
            host, port = self.consensus_peers[leader_id]
            await self.request(peer_id, host, port, "consensus.propose",
                               {"height": height, "value": dict(command)})
        deadline = asyncio.get_running_loop().time() + float(finality_timeout)
        while asyncio.get_running_loop().time() < deadline:
            if self.agent_prekey_claims.command_applied(command["command_id"]):
                certificates = self.certificate_store.export_range(height, 1)
                certificate = next((item for item in certificates
                                    if item.get("height") == height
                                    and item.get("value") == dict(command)), None)
                if certificate is None:
                    raise P2PError("prekey claim registry changed without its matching BFT commit certificate")
                return {"status": "finalized", "epoch": certificate["epoch"],
                        "height": certificate["height"], "value_hash": certificate["value_hash"],
                        "certificate": certificate}
            await asyncio.sleep(0.1)
        raise P2PError("BFT prekey command finality was not observed before timeout")

    async def submit_one_id_genesis(self, document: Mapping[str, Any],
                                    finality_timeout: float = 30.0) -> dict[str, Any]:
        """Submit a signed public ONE ID document and wait for its BFT finalization."""
        from .one_id import verify_one_id
        if self.consensus_engine is None or self.certificate_store is None or self.registry is None:
            raise P2PError("ONE ID registration requires an active BFT engine, certificate archive and registry")
        if not isinstance(document, Mapping) or document.get("revision") != 1:
            raise P2PError("ONE ID registration requires a revision-1 public identity document")
        if not verify_one_id(document):
            raise P2PError("ONE ID document signature or structure is invalid")
        self._require_bootstrap_ready()
        freshness = await self.require_fresh_bft_state()
        if not isinstance(freshness, Mapping) or freshness.get("fresh") is not True:
            raise P2PError("ONE ID registration requires a fresh authenticated BFT quorum")
        one_id = document["one_id"]
        current = self.registry.get_current(one_id)
        if current is not None:
            if dict(current) == dict(document):
                return {"status": "already_finalized", "one_id": one_id}
            raise P2PError("ONE ID already exists with a different document")
        if (isinstance(finality_timeout, bool) or not isinstance(finality_timeout, (int, float))
                or finality_timeout < 1 or finality_timeout > 120):
            raise P2PError("finality_timeout must be between 1 and 120 seconds")

        height = self.certificate_store.next_missing_height()
        command = {"operation": "identity.genesis", "document": dict(document)}
        self.registry.validate_consensus_command(
            self.consensus_engine.members.epoch, height, command, value_digest(command))
        leader_id = self.consensus_engine.leader(
            self.consensus_engine._state(height)["view"])
        if not self.validator_retired and leader_id == self.consensus_engine.validator_id:
            await self._dispatch("consensus.propose", {"height": height, "value": command})
        else:
            if leader_id not in self.consensus_peers:
                raise P2PError("current BFT leader is not configured as a consensus peer")
            peer_id = node_id_for_key(self.consensus_engine.members.validators[leader_id])
            if peer_id not in self.trusted_peers:
                raise P2PError("current BFT leader P2P identity is not pinned")
            host, port = self.consensus_peers[leader_id]
            await self.request(peer_id, host, port, "consensus.propose",
                               {"height": height, "value": command})

        deadline = asyncio.get_running_loop().time() + float(finality_timeout)
        while asyncio.get_running_loop().time() < deadline:
            current = self.registry.get_current(one_id)
            if current is not None and dict(current) == dict(document):
                certificates = self.certificate_store.export_range(height, 1)
                certificate = next((item for item in certificates
                                    if item.get("height") == height
                                    and item.get("value") == command), None)
                if certificate is None:
                    raise P2PError("identity appeared in the registry without its matching archived BFT certificate")
                return {
                    "status": "finalized",
                    "one_id": one_id,
                    "epoch": certificate["epoch"],
                    "height": certificate["height"],
                    "value_hash": certificate["value_hash"],
                    "certificate": certificate,
                }
            await asyncio.sleep(0.1)
        raise P2PError(
            "BFT finalization was not observed before timeout; the proposal may still be pending"
        )

    async def submit_one_id_transition(self, document: Mapping[str, Any],
                                       request_id: str,
                                       finality_timeout: float = 30.0) -> dict[str, Any]:
        """Submit a signed ONE ID controller transition and wait for BFT finality."""
        from .one_id import verify_one_id, verify_one_id_transition
        if self.consensus_engine is None or self.certificate_store is None or self.registry is None:
            raise P2PError("ONE ID recovery requires an active BFT engine, certificate archive and registry")
        if not isinstance(document, Mapping) or document.get("revision", 0) < 2:
            raise P2PError("ONE ID transition requires a revision-2-or-later document")
        if not isinstance(request_id, str) or not 16 <= len(request_id) <= 128:
            raise P2PError("ONE ID recovery request_id is invalid")
        if not verify_one_id(document):
            raise P2PError("ONE ID transition document signature or structure is invalid")
        self._require_bootstrap_ready()
        freshness = await self.require_fresh_bft_state()
        if not isinstance(freshness, Mapping) or freshness.get("fresh") is not True:
            raise P2PError("ONE ID transition requires a fresh authenticated BFT quorum")
        one_id = document["one_id"]
        current = self.registry.get_current(one_id)
        if current is None:
            raise P2PError("ONE ID does not exist in the current BFT registry")
        if dict(current) == dict(document):
            return {"status": "already_finalized", "one_id": one_id}
        if not verify_one_id_transition(current, document):
            raise P2PError("ONE ID transition does not extend the current registry revision")
        if (isinstance(finality_timeout, bool) or not isinstance(finality_timeout, (int, float))
                or finality_timeout < 1 or finality_timeout > 120):
            raise P2PError("finality_timeout must be between 1 and 120 seconds")

        height = self.certificate_store.next_missing_height()
        command = {"operation": "identity.transition", "document": dict(document),
                   "request_id": request_id}
        self.registry.validate_consensus_command(
            self.consensus_engine.members.epoch, height, command, value_digest(command))
        leader_id = self.consensus_engine.leader(
            self.consensus_engine._state(height)["view"])
        if not self.validator_retired and leader_id == self.consensus_engine.validator_id:
            await self._dispatch("consensus.propose", {"height": height, "value": command})
        else:
            if leader_id not in self.consensus_peers:
                raise P2PError("current BFT leader is not configured as a consensus peer")
            peer_id = node_id_for_key(self.consensus_engine.members.validators[leader_id])
            if peer_id not in self.trusted_peers:
                raise P2PError("current BFT leader P2P identity is not pinned")
            host, port = self.consensus_peers[leader_id]
            await self.request(peer_id, host, port, "consensus.propose",
                               {"height": height, "value": command})

        deadline = asyncio.get_running_loop().time() + float(finality_timeout)
        while asyncio.get_running_loop().time() < deadline:
            current = self.registry.get_current(one_id)
            if current is not None and dict(current) == dict(document):
                certificates = self.certificate_store.export_range(height, 1)
                certificate = next((item for item in certificates
                                    if item.get("height") == height
                                    and item.get("value") == command), None)
                if certificate is None:
                    raise P2PError("identity transition appeared without its matching archived BFT certificate")
                return {
                    "status": "finalized", "one_id": one_id,
                    "epoch": certificate["epoch"], "height": certificate["height"],
                    "value_hash": certificate["value_hash"], "certificate": certificate,
                }
            await asyncio.sleep(0.1)
        raise P2PError("ONE ID transition finality was not observed before timeout")

    async def submit_governance_proposal(self, proposal: Mapping[str, Any], height: int) -> dict[str, Any]:
        """Submit a signed proposal for BFT admission and creation anchoring."""
        scheduler = self.governance_lifecycle_scheduler
        integration = getattr(scheduler, "consensus", None) if scheduler is not None else None
        if integration is None or self.consensus_engine is None:
            raise P2PError("BFT Governance Consensus Integration is not configured")
        self._require_bootstrap_ready()
        command = integration.proposal_command(proposal)
        integration.validate_proposal_command(command)
        return await self._submit_governance_application_command(command, height)

    async def submit_governance_ballot(self, ballot: Mapping[str, Any], height: int) -> dict[str, Any]:
        """Submit a signed ballot for BFT validation and ordered delivery."""
        scheduler = self.governance_lifecycle_scheduler
        integration = getattr(scheduler, "consensus", None) if scheduler is not None else None
        if integration is None or self.consensus_engine is None:
            raise P2PError("BFT Governance Consensus Integration is not configured")
        self._require_bootstrap_ready()
        command = {"operation": "governance.ballot.submit", "ballot": dict(ballot)}
        integration.validate_ballot_command(command)
        return await self._submit_governance_application_command(command, height)

    async def _submit_governance_application_command(self, command: Mapping[str, Any],
                                                     height: int) -> dict[str, Any]:
        if isinstance(height, bool) or not isinstance(height, int) or height < 0:
            raise P2PError("height must be a non-negative integer")
        self._require_ruleset_ready()
        leader_id = self.consensus_engine.leader(self.consensus_engine._state(height)["view"])
        if not self.validator_retired and leader_id == self.consensus_engine.validator_id:
            outbound = self.consensus_engine.propose(height, dict(command))
            for item in outbound:
                if self.consensus_peers:
                    await self.broadcast(self.consensus_peers, "consensus.message", {"message": item})
            return {"submitted": True, "leader": leader_id, "outbound_count": len(outbound)}
        if leader_id not in self.consensus_peers:
            raise P2PError("current BFT leader is not configured as a consensus peer")
        peer_id = node_id_for_key(self.consensus_engine.members.validators[leader_id])
        if peer_id not in self.trusted_peers:
            raise P2PError("current BFT leader P2P identity is not pinned")
        host, port = self.consensus_peers[leader_id]
        result = await self.request(peer_id, host, port, "consensus.propose",
                                    {"height": height, "value": dict(command)})
        return {"submitted": True, "leader": leader_id, "result": result}

    async def submit_governance_lifecycle_transition(self, command: Mapping[str, Any],
                                                       height: int) -> dict[str, Any]:
        """Submit a deterministic lifecycle transition to the active BFT leader."""
        self._require_bootstrap_ready()
        if self.governance_lifecycle_scheduler is None or self.consensus_engine is None:
            raise P2PError("BFT and Governance Lifecycle Scheduler must both be configured")
        if isinstance(height, bool) or not isinstance(height, int) or height < 0:
            raise P2PError("height must be a non-negative integer")
        self._require_ruleset_ready()
        if getattr(self.governance_lifecycle_scheduler, "consensus", None) is not None:
            self.governance_lifecycle_scheduler.validate_consensus_command(
                command, self.consensus_engine.members.epoch, height)
        else:
            self.governance_lifecycle_scheduler.validate_command(command)
        leader_id = self.consensus_engine.leader(
            self.consensus_engine._state(height)["view"])
        if not self.validator_retired and leader_id == self.consensus_engine.validator_id:
            outbound = self.consensus_engine.propose(height, dict(command))
            for item in outbound:
                if self.consensus_peers:
                    await self.broadcast(self.consensus_peers, "consensus.message", {"message": item})
            return {"submitted": True, "leader": leader_id, "outbound_count": len(outbound)}
        if leader_id not in self.consensus_peers:
            raise P2PError("current BFT leader is not configured as a consensus peer")
        leader_peer_id = node_id_for_key(self.consensus_engine.members.validators[leader_id])
        if leader_peer_id not in self.trusted_peers:
            raise P2PError("current BFT leader P2P identity is not pinned")
        host, port = self.consensus_peers[leader_id]
        result = await self.request(
            leader_peer_id, host, port, "consensus.propose",
            {"height": height, "value": dict(command)})
        return {"submitted": True, "leader": leader_id, "result": result}

    async def submit_governance_decision(self, proposal_id: str, height: int) -> dict[str, Any]:
        """Submit a closed governance result to the active BFT leader."""
        self._require_bootstrap_ready()
        if self.decision_ledger is None or self.consensus_engine is None:
            raise P2PError("BFT and Constitutional Decision Ledger must both be configured")
        if isinstance(height, bool) or not isinstance(height, int) or height < 0:
            raise P2PError("height must be a non-negative integer")
        self._require_ruleset_ready()
        command = self.decision_ledger.command_for_proposal(proposal_id)
        self.decision_ledger.verify_command(command)
        leader_id = self.consensus_engine.leader(
            self.consensus_engine._state(height)["view"])
        if not self.validator_retired and leader_id == self.consensus_engine.validator_id:
            outbound = self.consensus_engine.propose(height, command)
            for item in outbound:
                if self.consensus_peers:
                    await self.broadcast(self.consensus_peers, "consensus.message", {"message": item})
            return {"submitted": True, "leader": leader_id, "outbound_count": len(outbound)}
        if leader_id not in self.consensus_peers:
            raise P2PError("current BFT leader is not configured as a consensus peer")
        leader_peer_id = node_id_for_key(self.consensus_engine.members.validators[leader_id])
        if leader_peer_id not in self.trusted_peers:
            raise P2PError("current BFT leader P2P identity is not pinned")
        host, port = self.consensus_peers[leader_id]
        result = await self.request(leader_peer_id, host, port, "consensus.propose",
                                    {"height": height, "value": command})
        return {"submitted": True, "leader": leader_id, "result": result}

    async def submit_treasury_event(self, event_type: str, payload: Mapping[str, Any],
                                    idempotency_key: str, height: int) -> dict[str, Any]:
        """Submit a Treasury event to the current BFT leader for quorum finality."""
        self._require_bootstrap_ready()
        self._require_treasury_integrity()
        if self.consensus_engine is None:
            raise P2PError("BFT consensus engine is not configured")
        if (not isinstance(event_type, str) or not event_type.endswith(".v1")
                or not isinstance(payload, Mapping)
                or not isinstance(idempotency_key, str) or not idempotency_key):
            raise P2PError("invalid Treasury event submission")
        if isinstance(height, bool) or not isinstance(height, int) or height < 0:
            raise P2PError("height must be a non-negative integer")
        command = {
            "operation": "treasury.ledger_event",
            "event_type": event_type,
            "payload": dict(payload),
            "idempotency_key": idempotency_key,
        }
        leader_id = self.consensus_engine.leader(
            self.consensus_engine._state(height)["view"])
        if not self.validator_retired and leader_id == self.consensus_engine.validator_id:
            outbound = self.consensus_engine.propose(height, command)
            for item in outbound:
                if self.consensus_peers:
                    await self.broadcast(self.consensus_peers, "consensus.message", {"message": item})
            return {"submitted": True, "leader": leader_id, "outbound_count": len(outbound)}
        if leader_id not in self.consensus_peers:
            raise P2PError("current BFT leader is not configured as a consensus peer")
        leader_peer_id = node_id_for_key(self.consensus_engine.members.validators[leader_id])
        if leader_peer_id not in self.trusted_peers:
            raise P2PError("current BFT leader P2P identity is not pinned")
        host, port = self.consensus_peers[leader_id]
        result = await self.request(leader_peer_id, host, port, "consensus.propose",
                                    {"height": height, "value": command})
        return {"submitted": True, "leader": leader_id, "result": result}

    async def submit_treasury_snapshot_checkpoint(self, snapshot_report: Mapping[str, Any],
                                                   height: int) -> dict[str, Any]:
        """Quorum-certify an exact Treasury snapshot commitment and return its BFT certificate."""
        self._require_bootstrap_ready()
        self._require_treasury_integrity()
        if self.consensus_engine is None or self.certificate_store is None or self.treasury_ledger is None:
            raise P2PError("BFT, certificate archive and Treasury Ledger are required")
        if not isinstance(snapshot_report, Mapping):
            raise P2PError("snapshot report must be an object")
        command = {
            "operation": "treasury.snapshot.checkpoint",
            "ledger_id": snapshot_report.get("ledger_id"),
            "sequence": snapshot_report.get("sequence"),
            "last_hash": snapshot_report.get("last_hash"),
            "state_hash": snapshot_report.get("state_hash"),
            "snapshot_hash": snapshot_report.get("snapshot_hash"),
        }
        try:
            self.treasury_ledger.validate_snapshot_checkpoint(
                self.consensus_engine.members.epoch, height, command, value_digest(command))
        except Exception as exc:
            raise P2PError("Treasury snapshot does not match the current finalized Ledger state: " + str(exc)) from exc
        leader_id = self.consensus_engine.leader(
            self.consensus_engine._state(height)["view"])
        if not self.validator_retired and leader_id == self.consensus_engine.validator_id:
            outbound = self.consensus_engine.propose(height, command)
            for item in outbound:
                if self.consensus_peers:
                    await self.broadcast(self.consensus_peers, "consensus.message", {"message": item})
            certificate = self.certificate_store.build_local(height)
        else:
            if leader_id not in self.consensus_peers:
                raise P2PError("current BFT leader is not configured as a consensus peer")
            leader_peer_id = node_id_for_key(self.consensus_engine.members.validators[leader_id])
            if leader_peer_id not in self.trusted_peers:
                raise P2PError("current BFT leader P2P identity is not pinned")
            host, port = self.consensus_peers[leader_id]
            await self.request(leader_peer_id, host, port, "consensus.propose",
                               {"height": height, "value": command})
            response = await self.request(
                leader_peer_id, host, port, "consensus.sync.request",
                {"start_height": height, "limit": 1})
            certificates = response.get("certificates")
            if not isinstance(certificates, list) or len(certificates) != 1:
                raise P2PError("BFT leader did not return the Treasury snapshot certificate")
            certificate = certificates[0]
        if (certificate.get("value") != command
                or not self.verify_treasury_snapshot_certificate(command["snapshot_hash"], certificate)):
            raise P2PError("returned BFT certificate does not certify this Treasury snapshot")
        return certificate

    def verify_treasury_snapshot_certificate(self, snapshot_hash: str,
                                             certificate: Mapping[str, Any]) -> bool:
        if self.certificate_store is None or self.consensus_engine is None:
            raise P2PError("BFT certificate verification is not configured")
        if (not isinstance(snapshot_hash, str) or not isinstance(certificate, Mapping)
                or certificate.get("value_hash") is None
                or not isinstance(certificate.get("value"), Mapping)):
            return False
        value = certificate["value"]
        if (value.get("operation") != "treasury.snapshot.checkpoint"
                or value.get("snapshot_hash") != snapshot_hash
                or (self.treasury_ledger is not None
                    and value.get("ledger_id") != self.treasury_ledger.ledger_id)):
            return False
        epoch = certificate.get("epoch")
        try:
            members = (self.consensus_engine.members if epoch == self.consensus_engine.members.epoch
                       else self._verified_validator_set_for_epoch(epoch))
            verify_commit_certificate_for_members(certificate, members)
        except Exception:
            return False
        # A valid old quorum certificate is not proof that it is the newest checkpoint.
        # Require an external monotonic anchor (e.g. a separately pinned quorum checkpoint).
        if self.treasury_snapshot_anchor_verifier is None:
            return False
        try:
            return self.treasury_snapshot_anchor_verifier(
                value["ledger_id"], epoch, certificate["height"], snapshot_hash
            ) is True
        except Exception:
            return False

    async def fetch_finalized_decision_from_peer(self, peer_id: str, host: str, port: int,
                                                  proposal_id: str) -> dict[str, Any]:
        if self.decision_ledger is None or self.certificate_store is None:
            raise P2PError("BFT and Constitutional Decision Ledger must both be configured")
        response = await self.request(peer_id, host, port, "governance.finalized.get",
                                      {"proposal_id": proposal_id})
        finalized, certificate = response.get("finalized"), response.get("commit_certificate")
        if finalized is None or not isinstance(certificate, Mapping):
            raise P2PError("peer has no BFT-finalized decision for this proposal")
        try:
            self.certificate_store.verify(certificate)
            expected = self.decision_ledger.command_for(finalized["bundle"])
            if (certificate["epoch"] != finalized["epoch"]
                    or certificate["height"] != finalized["height"]
                    or certificate["value_hash"] != finalized["command_hash"]
                    or certificate["value"] != expected):
                raise DecisionLedgerError("commit certificate does not bind the requested decision")
            self.certificate_store.import_and_apply(certificate)
        except (CommitCertificateError, DecisionLedgerError) as exc:
            raise P2PError("peer supplied an invalid finalized decision proof: " + str(exc)) from exc
        return self.decision_ledger.get(proposal_id)

    async def synchronize_decision_ledger_from_peer(self, peer_id: str, host: str, port: int,
                                                      start_height: int | None = None,
                                                      limit: int = 100) -> int:
        if self.decision_ledger is None or self.certificate_store is None:
            raise P2PError("BFT and Constitutional Decision Ledger must both be configured")
        try:
            return await self.synchronize_from_peer(peer_id, host, port, start_height, limit)
        except (P2PError, CommitCertificateError) as exc:
            raise P2PError("constitutional decision anti-entropy failed: " + str(exc)) from exc

    async def synchronize_ruleset_history_from_peer(self, peer_id: str, host: str, port: int) -> int:
        """Bootstrap append-only rulesets from genesis using historical BFT certificates."""
        if self.rules_engine is None or self.epoch_store is None:
            raise P2PError("local Rules Engine and complete trusted validator epoch history are required")
        if self.consensus_peers is None or self.epoch_store is None:
            raise P2PError("validator peer addresses and trusted epoch history are required")
        try:
            latest_epoch = self.epoch_store.latest_set.epoch
            active_set = self._verified_validator_set_for_epoch(latest_epoch)
            candidates = []
            for validator_id, address in self.consensus_peers.items():
                public_key = active_set.validators.get(validator_id)
                if public_key is None:
                    continue
                candidate_id = node_id_for_key(public_key)
                if candidate_id in self.trusted_peers:
                    candidates.append((validator_id, candidate_id, address))
            if not any(candidate_id == peer_id and address == (host, port)
                       for _, candidate_id, address in candidates):
                raise P2PError("bootstrap peer is not a pinned member of the active validator set")
            responses = await asyncio.gather(*[
                self.request(candidate_id, address[0], address[1], "ruleset.history.get",
                             {"after_revision": self.rules_engine.active_revision, "limit": 20})
                for _, candidate_id, address in candidates
            ], return_exceptions=True)
            heads = {}
            for candidate, response in zip(candidates, responses):
                if isinstance(response, Exception):
                    continue
                if (response.get("protocol") != "ocw-ruleset-history"
                        or response.get("protocol_version") != "0.1.0"
                        or response.get("genesis_hash") != self.rules_engine.history()[0]["ruleset_hash"]):
                    continue
                head = (response.get("head_revision"), response.get("head_hash"))
                heads.setdefault(head, []).append(candidate)
            quorum_heads = [(head, peers) for head, peers in heads.items()
                            if len(peers) >= active_set.quorum_size]
            if len(quorum_heads) != 1:
                raise P2PError("no unique quorum-certified current ruleset head was reported by active validators")
            expected_head, agreeing = quorum_heads[0]
            selected_id, selected_address = agreeing[0][1], agreeing[0][2]
            imported = 0
            after_revision = self.rules_engine.active_revision
            while True:
                response = await self.request(
                    selected_id, selected_address[0], selected_address[1], "ruleset.history.get",
                    {"after_revision": after_revision, "limit": 20})
                if (response.get("head_revision"), response.get("head_hash")) != expected_head:
                    raise P2PError("selected peer changed its certified ruleset head during pagination")
                def verify_historical_certificate(certificate):
                    epoch = certificate.get("epoch")
                    members = self._verified_validator_set_for_epoch(epoch)
                    return verify_commit_certificate_for_members(certificate, members)
                imported += self.rules_engine.import_certified_history(
                    response, verify_historical_certificate)
                activations = response["activations"]
                if not response["has_more"]:
                    if (self.rules_engine.active_revision != expected_head[0]
                            or self.rules_engine.active_hash != expected_head[1]):
                        raise P2PError("downloaded ruleset history does not reach the validator-quorum head")
                    self.rules_engine.mark_bootstrap_verified(expected_head[0], expected_head[1])
                    break
                if len(activations) != 20:
                    raise P2PError("peer returned an incomplete paginated ruleset history page")
                after_revision += len(activations)
        except Exception as exc:
            raise P2PError("ruleset history bootstrap rejected: " + str(exc)) from exc
        return imported

    async def synchronize_governance_from_peer(self, peer_id: str, host: str, port: int,
                                               limit: int = 100):
        """Use certified BFT recovery; retain bundle bootstrap only for legacy non-BFT nodes."""
        self._require_bootstrap_ready()
        if self.governance_recovery is not None:
            try:
                return await self.governance_recovery.synchronize_from_peer(
                    self, peer_id, host, port, limit=limit)
            except GovernanceRecoveryError as exc:
                raise P2PError("certified Governance synchronization failed: " + str(exc)) from exc
        if self.consensus_engine is not None or self.governance_store is None:
            raise P2PError("BFT Governance recovery is not configured")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise P2PError("governance page size must be between 1 and 100")
        imported, offset, total, state_hash = 0, 0, None, None
        while total is None or offset < total:
            response = await self.request(peer_id, host, port, "governance.sync",
                                          {"limit": limit, "offset": offset})
            bundles, page_total = response.get("proposals"), response.get("total_count")
            if (not isinstance(bundles, list) or len(bundles) > limit
                    or isinstance(page_total, bool) or not isinstance(page_total, int)
                    or page_total < 0 or response.get("offset") != offset):
                raise P2PError("peer returned an invalid Governance page")
            page_hash = response.get("state_hash")
            if not isinstance(page_hash, str) or len(page_hash) != 64:
                raise P2PError("Governance page has no valid state commitment")
            if total is None:
                total, state_hash = page_total, page_hash
            elif page_total != total or page_hash != state_hash:
                raise P2PError("Governance state changed during bootstrap pagination")
            if len(bundles) != min(limit, max(0, total - offset)):
                raise P2PError("Governance page has a gap or is incomplete")
            for bundle in bundles:
                try:
                    if self.governance_store.import_proposal_bundle(bundle):
                        imported += 1
                except GovernanceError as exc:
                    raise P2PError("peer supplied invalid governance data: " + str(exc)) from exc
            offset += len(bundles)
            if not bundles:
                break
        return imported

    async def broadcast_governance_proposal(self, proposal_id: str,
                                            peer_addresses: Mapping[str, tuple[str, int]]) -> int:
        self._require_bootstrap_ready()
        if self.governance_store is None:
            raise P2PError("this node has no governance store configured")
        bundle = self.governance_store.get_proposal(proposal_id)
        if bundle is None:
            raise P2PError("unknown governance proposal")
        if not isinstance(peer_addresses, Mapping):
            raise P2PError("peer_addresses must map pinned peer IDs to host/port")
        results = await asyncio.gather(*[
            self.request(peer_id, host, port, "governance.proposal.publish", {"bundle": bundle})
            for peer_id, (host, port) in peer_addresses.items()
            if peer_id in self.trusted_peers
        ], return_exceptions=True)
        return sum(1 for result in results if not isinstance(result, Exception)
                   and result.get("accepted") is True)

    async def synchronize_epoch_from_peer(self, peer_id: str, host: str, port: int) -> int:
        if self.epoch_store is None:
            raise P2PError("validator epoch transition store is not configured")
        response = await self.request(peer_id, host, port, "consensus.epoch.get", {})
        packages = response.get("anchored_transitions")
        if not isinstance(packages, list) or len(packages) > 256:
            raise P2PError("peer returned an invalid epoch transition chain")
        accepted = 0
        for package in packages:
            if not isinstance(package, Mapping):
                raise P2PError("malformed epoch transition package")
            transition_certificate = package.get("transition_certificate")
            anchor_certificate = package.get("commit_certificate")
            if not isinstance(transition_certificate, Mapping) or not isinstance(anchor_certificate, Mapping):
                continue
            transition = transition_certificate.get("transition", {})
            if not isinstance(transition, Mapping):
                raise P2PError("malformed transition statement")
            if transition.get("to_epoch") <= self.epoch_store.latest_set.epoch:
                continue
            try:
                governance_bundle = package.get("governance_bundle")
                if self.governance_store is not None and not self._bootstrap_in_progress:
                    if not isinstance(governance_bundle, Mapping):
                        raise GovernanceError("peer omitted constitutional governance authorization")
                    self.governance_store.verify_governed_validator_transition(governance_bundle, transition)
                self.epoch_store.add(transition_certificate)
                chain = self.epoch_store.export_chain()
                index = transition["from_epoch"] - self.epoch_store.genesis_set.epoch
                if index < 0 or index >= len(chain):
                    raise EpochTransitionError("transition source epoch is not in the trusted chain")
                old_set = (self.epoch_store.genesis_set if transition["from_epoch"] == self.epoch_store.genesis_set.epoch
                           else self.epoch_store._set_from_transition(chain[index - 1]["transition"]))
                verify_commit_certificate_for_members(anchor_certificate, old_set)
                self.epoch_store.record_commit_anchor(transition["to_epoch"], anchor_certificate, old_set)
                if self.governance_store is not None:
                    self.epoch_store.record_governance_authorization(transition["to_epoch"], governance_bundle)
                if self.consensus_engine is not None:
                    if transition["from_epoch"] != self.consensus_engine.members.epoch:
                        break
                    self.certificate_store.import_and_apply(anchor_certificate)
                    if not getattr(self.consensus_engine, "is_validator", True):
                        # Observer contexts follow the certified epoch chain without
                        # acquiring validator privileges or a private signing key.
                        self.consensus_engine.members = self.epoch_store._set_from_transition(transition)
                        accepted += 1
                        continue
                    # Existing validators advance one epoch at a time so their old BFT
                    # state is anchored before changing the engine's active membership.
                    accepted += 1
                    break
                accepted += 1
            except (EpochTransitionError, CommitCertificateError, GovernanceError) as exc:
                raise P2PError("peer supplied an invalid epoch transition: " + str(exc)) from exc
        return accepted

    def attach_consensus_engine(self, engine, at_height: int, epoch: int | None = None) -> None:
        """Attach a newly bootstrapped validator engine after verifying its epoch chain."""
        if self.epoch_store is None:
            raise P2PError("validator epoch transition store is not configured")
        if isinstance(at_height, bool) or not isinstance(at_height, int) or at_height < 0:
            raise P2PError("invalid validator bootstrap height")
        from .epoch_transition import validator_set_hash
        if self.governance_store is not None and not self._bootstrap_in_progress:
            self._require_ruleset_ready()
        expected_unverified = (self.epoch_store.validator_set_for(at_height)
                               if epoch is None else self.epoch_store.validator_set_for_epoch(epoch))
        expected = self._verified_validator_set_for_epoch(expected_unverified.epoch)
        if engine.members.epoch != expected.epoch or validator_set_hash(engine.members) != validator_set_hash(expected):
            raise P2PError("BFT engine membership does not match the verified epoch at bootstrap height")
        for certificate in self.epoch_store.export_chain():
            transition = certificate["transition"]
            if transition["activation_height"] <= at_height:
                if self.epoch_store.get_commit_anchor(transition["to_epoch"]) is None:
                    raise P2PError("verified epoch chain is missing a required BFT commit anchor")
        self.consensus_engine = engine
        engine.admission_gate = self._require_bootstrap_ready
        previous_value_validator = engine.value_validator
        def validate_application_value(value):
            if previous_value_validator is not None:
                previous_value_validator(value)
            if isinstance(value, Mapping) and value.get("operation") == "governance.decision":
                if self.decision_ledger is None:
                    raise GovernanceError("validator has no Constitutional Governance Layer configured")
                self._require_ruleset_ready()
                self.decision_ledger.verify_command(value)
            if isinstance(value, Mapping) and value.get("operation") == "governance.ruleset.activate":
                if self.rules_engine is None:
                    raise GovernanceError("validator has no Constitutional Rules Engine configured")
                self._require_ruleset_ready()
                self.rules_engine.verify_command(value)
        engine.value_validator = validate_application_value
        previous_value_validator_at = getattr(engine, "value_validator_at", None)
        def validate_application_value_at(height, value):
            if previous_value_validator_at is not None:
                previous_value_validator_at(height, value)
            if isinstance(value, Mapping) and value.get("operation") == "network.genesis":
                bridge = self.governance_reward_bridge
                if bridge is None or not bridge.validate_network_genesis_command(
                        value, engine.members.epoch, height):
                    raise P2PError("network genesis does not match the locally pinned creator manifest")
            if isinstance(value, Mapping) and value.get("operation") == "network.mainnet.activated":
                bridge = self.governance_reward_bridge
                if bridge is None or not bridge.validate_mainnet_activation_command(value):
                    raise P2PError("Mainnet activation lacks a valid pinned genesis or is a duplicate")
            if isinstance(value, Mapping) and value.get("operation") == "treasury.ledger_event":
                if self.treasury_ledger is None:
                    raise GovernanceError("validator has no Treasury Ledger configured")
                self.treasury_ledger.validate_consensus_command(
                    engine.members.epoch, height, value, value_digest(value))
            if isinstance(value, Mapping) and value.get("operation") == "treasury.snapshot.checkpoint":
                if self.treasury_ledger is None:
                    raise GovernanceError("validator has no Treasury Ledger configured")
                self.treasury_ledger.validate_snapshot_checkpoint(
                    engine.members.epoch, height, value, value_digest(value))
        engine.value_validator_at = validate_application_value_at
        self.validator_retired = not getattr(engine, "is_validator", True)
        def apply_synced_application_command(epoch, height, value, digest):
            if value.get("operation") == "governance.decision":
                if self.decision_ledger is None:
                    raise P2PError("governance decision ledger is not configured")
                return self.decision_ledger.apply_consensus_command(epoch, height, value, digest)
            if value.get("operation") == "governance.ruleset.activate":
                if self.rules_engine is None or value_digest(value) != digest:
                    raise P2PError("invalid or unconfigured ruleset activation command")
                return self.rules_engine.apply_consensus_command(epoch, height, value)
            if value.get("operation") == "treasury.ledger_event":
                if self.treasury_ledger is None:
                    raise P2PError("Treasury Ledger is not configured")
                return self.treasury_ledger.apply_consensus_command(epoch, height, value, digest)
            return None

        self.certificate_store = CommitCertificateStore(
            self.certificate_db, engine, self.registry,
            command_handler=apply_synced_application_command)
        previous_commit_handler = engine.commit_handler

        def apply_finalized_command(height, value, digest):
            certificate = self.certificate_store.build_local(height)
            self.certificate_store.store(certificate)
            if value.get("operation") == "governance.decision":
                if self.decision_ledger is None:
                    raise P2PError("governance decision ledger is not configured")
                self.decision_ledger.apply_consensus_command(engine.members.epoch, height, value, digest)
            elif value.get("operation") == "governance.ruleset.activate":
                if self.rules_engine is None:
                    raise P2PError("Constitutional Rules Engine is not configured")
                self.rules_engine.apply_consensus_command(engine.members.epoch, height, value)
            elif value.get("operation") == "treasury.ledger_event":
                if self.treasury_ledger is None:
                    raise P2PError("Treasury Ledger is not configured")
                self.treasury_ledger.apply_consensus_command(engine.members.epoch, height, value, digest)
            elif value.get("operation") not in {"validator.epoch_transition", "treasury.snapshot.checkpoint", "network.genesis", "network.mainnet.activated"}:
                self.registry.apply_consensus_command(engine.members.epoch, height, value, digest)
            if previous_commit_handler is not None:
                previous_commit_handler(height, value, digest)

        engine.commit_handler = apply_finalized_command
        self.certificate_store.recover_after_restart()
        self.checkpoint_manager = StateCheckpointManager(
            self.checkpoint_db, engine, self.registry, self.certificate_store,
            validator_set_resolver=self._verified_validator_set_for_epoch)
        self.checkpoint_manager.admission_gate = self._require_bootstrap_ready

    async def broadcast_epoch_transition(self, transition_certificate: Mapping[str, Any],
                                          commit_certificate: Mapping[str, Any],
                                          governance_bundle: Mapping[str, Any] | None = None) -> int:
        self._require_bootstrap_ready()
        if self.epoch_store is None:
            raise P2PError("validator epoch transition store is not configured")
        if not self.consensus_peers:
            return 0
        if self.governance_store is not None:
            if not isinstance(governance_bundle, Mapping):
                raise P2PError("constitutional governance authorization is required")
            self.governance_store.verify_governed_validator_transition(
                governance_bundle, transition_certificate["transition"])
        payload = {"transition_certificate": dict(transition_certificate),
                   "commit_certificate": dict(commit_certificate)}
        if governance_bundle is not None:
            payload["governance_bundle"] = dict(governance_bundle)
        results = await asyncio.gather(*[
            self.request(peer_id, host, port, "consensus.epoch.publish", payload)
            for peer_id, (host, port) in self.consensus_peers.items()
        ], return_exceptions=True)
        return sum(1 for result in results if not isinstance(result, Exception)
                   and result.get("accepted") is True)

    def activate_validator_epoch(self, next_height: int) -> bool:
        self._require_bootstrap_ready()
        if self.validator_retired:
            raise P2PError("observer node cannot activate a validator epoch")
        if self.epoch_store is None or self.consensus_engine is None:
            raise P2PError("validator epoch transition store is not configured")
        target_epoch = self.consensus_engine.members.epoch + 1
        chain = self.epoch_store.export_chain()
        index = target_epoch - self.epoch_store.genesis_set.epoch - 1
        if index < 0 or index >= len(chain):
            raise P2PError("next validator epoch transition is not available")
        transition = chain[index]["transition"]
        if next_height != transition["activation_height"]:
            raise P2PError("activation must occur exactly at the agreed epoch boundary")
        if transition["from_epoch"] != self.consensus_engine.members.epoch:
            raise P2PError("transition source epoch does not match the active BFT epoch")
        anchor = self.epoch_store.get_commit_anchor(target_epoch)
        if anchor is None:
            raise P2PError("transition has no verified old-epoch BFT commit anchor")
        digest = transition_hash(transition)
        try:
            verify_commit_certificate_for_members(anchor, self.consensus_engine.members)
            active = self.consensus_engine.activate_validator_set(
                self.epoch_store._set_from_transition(transition),
                transition["activation_height"], digest, transition["new_set_hash"])
        except (EpochTransitionError, CommitCertificateError, Exception) as exc:
            if isinstance(exc, P2PError):
                raise
            raise P2PError("validator epoch activation refused: " + str(exc)) from exc
        if not active:
            self.validator_retired = True
            # Keep the new validator set as a verification context so this
            # non-validator can follow later epoch transitions and commit proofs.
            self.certificate_store = CommitCertificateStore(
                self.certificate_db, self.consensus_engine, self.registry)
            return False
        self.validator_retired = False
        self.certificate_store = CommitCertificateStore(
            self.certificate_db, self.consensus_engine, self.registry)
        previous_commit_handler = self.consensus_engine.commit_handler
        def apply_finalized_command(height, value, value_hash):
            certificate = self.certificate_store.build_local(height)
            self.certificate_store.store(certificate)
            if value.get("operation") not in {"validator.epoch_transition", "network.genesis", "network.mainnet.activated"}:
                self.registry.apply_consensus_command(
                    self.consensus_engine.members.epoch, height, value, value_hash)
            if previous_commit_handler is not None:
                previous_commit_handler(height, value, value_hash)
        self.consensus_engine.commit_handler = apply_finalized_command
        self.certificate_store.recover_after_restart()
        self.checkpoint_manager = StateCheckpointManager(
            self.checkpoint_db, self.consensus_engine, self.registry, self.certificate_store)
        return True

    def create_checkpoint_vote(self, height: int) -> dict[str, Any]:
        self._require_bootstrap_ready()
        if self.checkpoint_manager is None:
            raise P2PError("this node has no checkpoint manager configured")
        try:
            return self.checkpoint_manager.create_vote(height)
        except CheckpointError as exc:
            raise P2PError("checkpoint vote refused: " + str(exc)) from exc

    def assemble_checkpoint_certificate(self, votes: list[Mapping[str, Any]]) -> dict[str, Any]:
        if self.checkpoint_manager is None:
            raise P2PError("this node has no checkpoint manager configured")
        try:
            return self.checkpoint_manager.assemble_certificate(votes)
        except CheckpointError as exc:
            raise P2PError("checkpoint certificate rejected: " + str(exc)) from exc

    def export_checkpoint_package(self, certificate: Mapping[str, Any]) -> dict[str, Any]:
        if self.checkpoint_manager is None:
            raise P2PError("this node has no checkpoint manager configured")
        try:
            return self.checkpoint_manager.create_package(certificate)
        except CheckpointError as exc:
            raise P2PError("checkpoint export failed: " + str(exc)) from exc

    def import_checkpoint_package(self, package: Mapping[str, Any]) -> bool:
        if self.checkpoint_manager is None:
            raise P2PError("this node has no checkpoint manager configured")
        try:
            return self.checkpoint_manager.import_package(package)
        except CheckpointError as exc:
            raise P2PError("checkpoint import failed: " + str(exc)) from exc

    async def synchronize_checkpoint_from_peer(self, peer_id: str, host: str, port: int,
                                                epoch: int, height: int) -> bool:
        if self.checkpoint_manager is None:
            raise P2PError("this node has no checkpoint manager configured")
        response = await self.request(peer_id, host, port, "consensus.checkpoint.get",
                                      {"epoch": epoch, "height": height})
        package = response.get("package")
        if not isinstance(package, Mapping):
            raise P2PError("peer returned no checkpoint package")
        return self.import_checkpoint_package(package)

    async def recover_treasury_from_network(
        self, *, rollback_anchor_verifier, recovery_id: str,
        min_sources: int = 2, limit: int = 100,
    ) -> dict[str, Any]:
        """Recover the Treasury journal from matching, independently sourced BFT histories.

        Peer copies are transport sources only. Each certificate is verified
        locally against the trusted historical ValidatorSet; a minimum number
        of distinct pinned peers must report the same complete (epoch,height,
        value_hash) sequence. The external monotonic anchor remains mandatory.
        """
        if self.treasury_ledger is None or self.certificate_store is None:
            raise P2PError("Treasury Ledger and BFT certificate archive are required")
        if self.treasury_integrity_monitor is None:
            raise P2PError("continuous Treasury integrity monitor is required for safe recovery")
        if getattr(self.treasury_ledger, "_store", None) is None:
            raise P2PError("durable Treasury journal storage is required")
        if not callable(rollback_anchor_verifier):
            raise P2PError("external rollback-anchor verifier is required")
        if (isinstance(min_sources, bool) or not isinstance(min_sources, int)
                or min_sources < 2 or isinstance(limit, bool)
                or not isinstance(limit, int) or not 1 <= limit <= 100):
            raise P2PError("recovery requires at least two sources and a page limit from 1 to 100")
        if self.consensus_engine is None:
            raise P2PError("BFT consensus engine is required")
        if self.treasury_integrity_monitor.healthy:
            raise P2PError("Treasury recovery is only permitted while the Ledger is quarantined")
        async with self._treasury_recovery_lock:
            self.treasury_integrity_monitor.invalidate("TREASURY_NETWORK_RECOVERY_IN_PROGRESS")
            genesis_epoch = (self.epoch_store.genesis_set.epoch
                             if self.epoch_store is not None
                             else self.consensus_engine.members.epoch)
            active_epoch = self.consensus_engine.members.epoch
            if active_epoch < genesis_epoch:
                raise P2PError("active validator epoch precedes trusted genesis epoch")
            epochs = list(range(genesis_epoch, active_epoch + 1))
            peer_sources = []
            for validator_id, address in self.consensus_peers.items():
                if not isinstance(address, (tuple, list)) or len(address) != 2:
                    continue
                public_key = (self.consensus_engine.members.validators.get(validator_id)
                              if self.consensus_engine.members.epoch == active_epoch else None)
                if public_key is None and self.epoch_store is not None:
                    try:
                        public_key = self._verified_validator_set_for_epoch(active_epoch).validators.get(validator_id)
                    except Exception:
                        public_key = None
                if public_key is None:
                    continue
                peer_id = node_id_for_key(public_key)
                if peer_id == self.node_id or peer_id not in self.trusted_peers:
                    continue
                if raw_public_key_bytes(self.trusted_peers[peer_id]) != raw_public_key_bytes(public_key):
                    continue
                peer_sources.append((peer_id, address[0], address[1]))
            if len({item[0] for item in peer_sources}) < min_sources:
                raise P2PError("insufficient distinct pinned peers for Treasury recovery")

            candidates = []
            source_errors = {}
            for peer_id, host, port in peer_sources:
                history = []
                try:
                    for epoch in epochs:
                        members = (self.consensus_engine.members if self.epoch_store is None
                                   and epoch == active_epoch
                                   else self._verified_validator_set_for_epoch(epoch))
                        start = 0
                        tip_height = None
                        while True:
                            response = await self.request(
                                peer_id, host, port, "treasury.recovery.history.get",
                                {"epoch": epoch, "start_height": start, "limit": limit},
                                timeout=20,
                            )
                            if (not isinstance(response, Mapping)
                                    or response.get("epoch") != epoch
                                    or response.get("start_height") != start
                                    or isinstance(response.get("tip_height"), bool)
                                    or not isinstance(response.get("tip_height"), int)
                                    or response.get("tip_height") < -1):
                                raise P2PError("peer returned malformed recovery history metadata")
                            if tip_height is None:
                                tip_height = response["tip_height"]
                            elif tip_height != response["tip_height"]:
                                raise P2PError("peer changed its advertised epoch tip during recovery")
                            batch = response.get("certificates")
                            if not isinstance(batch, list) or len(batch) > limit:
                                raise P2PError("peer returned an invalid certificate page")
                            if not batch:
                                if start <= tip_height:
                                    raise P2PError("peer history is incomplete before its advertised tip")
                                break
                            expected = start
                            for certificate in batch:
                                if (not isinstance(certificate, Mapping)
                                        or certificate.get("epoch") != epoch
                                        or certificate.get("height") != expected):
                                    raise P2PError("peer history contains a gap or reordered certificate")
                                verify_commit_certificate_for_members(certificate, members)
                                history.append(dict(certificate))
                                expected += 1
                            start = expected
                            if start > tip_height:
                                break
                            if len(batch) < limit:
                                raise P2PError("peer stopped before its advertised epoch tip")
                    coordinates = [(item["epoch"], item["height"], item["value_hash"])
                                   for item in history]
                    if not coordinates:
                        raise P2PError("peer supplied no certified BFT history")
                    candidates.append((peer_id, coordinates, history))
                except Exception as exc:
                    source_errors[peer_id] = type(exc).__name__ + ": " + str(exc)[:200]

            groups = {}
            for peer_id, coordinates, history in candidates:
                key = tuple(coordinates)
                groups.setdefault(key, []).append((peer_id, history))
            matching = max(groups.values(), key=len, default=[])
            if len(matching) < min_sources:
                raise P2PError(
                    "no complete matching certified history from enough independent peers; "
                    + str({"valid_sources": len(candidates), "errors": source_errors})
                )
            certificates = matching[0][1]
            from .treasury_recovery import recover_treasury_journal, TreasuryRecoveryError
            from .treasury_ledger import TreasuryLedger
            journal_path = self.treasury_ledger._store.path
            ledger_id = self.treasury_ledger.ledger_id
            try:
                historical_sets = {
                    epoch: (self.consensus_engine.members if self.epoch_store is None
                            and epoch == active_epoch
                            else self._verified_validator_set_for_epoch(epoch))
                    for epoch in epochs
                }
                result = recover_treasury_journal(
                    journal_path, ledger_id=ledger_id, certificates=certificates,
                    validator_sets=historical_sets,
                    rollback_anchor_verifier=rollback_anchor_verifier,
                    recovery_id=recovery_id,
                )
                rebuilt = TreasuryLedger(ledger_id=ledger_id, storage_path=journal_path)
                self.treasury_ledger = rebuilt
                self.treasury_integrity_monitor.ledger = rebuilt
                # Rebuild the local certificate archive and BFT application tip
                # before the monitor queries the active epoch's finalized height.
                for certificate in certificates:
                    if certificate["epoch"] == active_epoch:
                        self.certificate_store.import_and_apply(certificate)
                    else:
                        self.certificate_store.store_historical(
                            certificate, historical_sets[certificate["epoch"]])
                report = await self.treasury_integrity_monitor.run_once()
                result["post_recovery_audit"] = report
                result["matching_sources"] = sorted(item[0] for item in matching)
                result["rejected_sources"] = source_errors
                result["quarantine_cleared"] = self.treasury_integrity_monitor.healthy
                return result
            except Exception as exc:
                self.treasury_integrity_monitor.invalidate(
                    "TREASURY_NETWORK_RECOVERY_FAILED: " + str(exc))
                if isinstance(exc, TreasuryRecoveryError):
                    raise P2PError("certified Treasury recovery failed: " + str(exc)) from exc
                raise P2PError("Treasury recovery or post-recovery audit failed: " + str(exc)) from exc

    async def recover_treasury_from_snapshot_network(
        self, *, rollback_anchor_verifier, recovery_id: str,
        min_sources: int = 2, limit: int = 100,
    ) -> dict[str, Any]:
        """Fast recovery from matching peer snapshots plus a quorum-certified BFT suffix."""
        if (self.treasury_ledger is None or self.certificate_store is None
                or self.treasury_snapshot_path is None):
            raise P2PError("Treasury Ledger, BFT archive and local snapshot path are required")
        if self.treasury_integrity_monitor is None:
            raise P2PError("continuous Treasury integrity monitor is required for safe recovery")
        if getattr(self.treasury_ledger, "_store", None) is None:
            raise P2PError("durable Treasury journal storage is required")
        if not callable(rollback_anchor_verifier):
            raise P2PError("external rollback-anchor verifier is required")
        if (isinstance(min_sources, bool) or not isinstance(min_sources, int)
                or min_sources < 2 or isinstance(limit, bool)
                or not isinstance(limit, int) or not 1 <= limit <= 100):
            raise P2PError("recovery requires at least two sources and a page limit from 1 to 100")
        if self.consensus_engine is None or self.treasury_integrity_monitor.healthy:
            raise P2PError("BFT must be configured and Treasury must be quarantined")
        if self.treasury_snapshot_anchor_verifier is None:
            raise P2PError("a trusted snapshot checkpoint anchor verifier is required")
        async with self._treasury_recovery_lock:
            self.treasury_integrity_monitor.invalidate("TREASURY_SNAPSHOT_FAST_RECOVERY_IN_PROGRESS")
            active_epoch = self.consensus_engine.members.epoch
            active_set = self._verified_validator_set_for_epoch(active_epoch) if self.epoch_store is not None else self.consensus_engine.members
            sources = []
            for validator_id, address in self.consensus_peers.items():
                public_key = active_set.validators.get(validator_id)
                if (public_key is None or not isinstance(address, (tuple, list)) or len(address) != 2):
                    continue
                peer_id = node_id_for_key(public_key)
                if (peer_id == self.node_id or peer_id not in self.trusted_peers
                        or raw_public_key_bytes(self.trusted_peers[peer_id]) != raw_public_key_bytes(public_key)):
                    continue
                sources.append((peer_id, address[0], address[1]))
            if len({item[0] for item in sources}) < min_sources:
                raise P2PError("insufficient distinct pinned peers for snapshot fast recovery")

            async def fetch_snapshot(peer_id, host, port):
                offset, expected_size, expected_digest = 0, None, None
                chunks = []
                while True:
                    response = await self.request(
                        peer_id, host, port, "treasury.snapshot.get",
                        {"offset": offset, "chunk_size": 512 * 1024}, timeout=30)
                    if not isinstance(response, Mapping):
                        raise P2PError("peer returned malformed snapshot chunk")
                    if expected_size is None:
                        expected_size, expected_digest = response.get("total_size"), response.get("sha256")
                        if (isinstance(expected_size, bool) or not isinstance(expected_size, int)
                                or not 1 <= expected_size <= 256 * 1024 * 1024
                                or not isinstance(expected_digest, str) or len(expected_digest) != 64):
                            raise P2PError("peer returned invalid snapshot metadata")
                    if (response.get("offset") != offset
                            or response.get("total_size") != expected_size
                            or response.get("sha256") != expected_digest):
                        raise P2PError("peer changed snapshot transfer metadata")
                    data = _b64d(response.get("data"))
                    if not data and expected_size:
                        raise P2PError("peer returned an empty snapshot chunk")
                    chunks.append(data)
                    offset += len(data)
                    if offset > expected_size:
                        raise P2PError("snapshot transfer exceeded advertised size")
                    if response.get("eof") is True:
                        break
                    if offset >= expected_size:
                        raise P2PError("peer omitted snapshot end marker")
                raw = b"".join(chunks)
                if len(raw) != expected_size or hashlib.sha256(raw).hexdigest() != expected_digest:
                    raise P2PError("snapshot transfer digest or size mismatch")
                try:
                    document = strict_json_loads(raw)
                except Exception as exc:
                    raise P2PError("snapshot JSON is malformed") from exc
                if not isinstance(document, Mapping):
                    raise P2PError("snapshot document is not an object")
                return dict(document)

            snapshot_candidates, source_errors = [], {}
            for peer_id, host, port in sources:
                try:
                    document = await fetch_snapshot(peer_id, host, port)
                    from .treasury_snapshot import _digest
                    checkpoint = document.get("certificate")
                    snapshot_hash = document.get("snapshot_hash")
                    epoch = checkpoint.get("epoch") if isinstance(checkpoint, Mapping) else None
                    if type(epoch) is not int or epoch < 0 or epoch > active_epoch:
                        raise P2PError("snapshot checkpoint epoch is outside trusted validator history")
                    members = self.consensus_engine.members if self.epoch_store is None and epoch == active_epoch else self._verified_validator_set_for_epoch(epoch)
                    verify_commit_certificate_for_members(checkpoint, members)
                    if (document.get("ledger_id") != self.treasury_ledger.ledger_id
                            or document.get("state_hash") != _digest(document.get("state"))
                            or document.get("snapshot_hash") != _digest({
                                key: document[key] for key in
                                ("format", "ledger_id", "sequence", "last_hash", "state", "state_hash")
                            })):
                        raise P2PError("snapshot content hash or Ledger binding is invalid")
                    command = checkpoint.get("value")
                    expected = {
                        "operation": "treasury.snapshot.checkpoint",
                        "ledger_id": document["ledger_id"],
                        "sequence": document["sequence"],
                        "last_hash": document["last_hash"],
                        "state_hash": document["state_hash"],
                        "snapshot_hash": snapshot_hash,
                    }
                    if command != expected:
                        raise P2PError("snapshot BFT checkpoint does not bind the exact snapshot")
                    snapshot_candidates.append((peer_id, document))
                except Exception as exc:
                    source_errors[peer_id] = type(exc).__name__ + ": " + str(exc)[:200]

            snapshot_groups = {}
            for peer_id, document in snapshot_candidates:
                cert = document["certificate"]
                key = (document["snapshot_hash"], cert["epoch"], cert["height"], cert["value_hash"])
                snapshot_groups.setdefault(key, []).append((peer_id, document))
            selected_snapshot_group = max(snapshot_groups.values(), key=len, default=[])
            if len(selected_snapshot_group) < min_sources:
                raise P2PError("no matching quorum-certified snapshot from enough pinned peers")
            snapshot_document = selected_snapshot_group[0][1]
            checkpoint = snapshot_document["certificate"]
            checkpoint_epoch, checkpoint_height = checkpoint["epoch"], checkpoint["height"]

            epochs = list(range(checkpoint_epoch, active_epoch + 1))
            validator_sets = {
                epoch: (self.consensus_engine.members if self.epoch_store is None and epoch == active_epoch
                        else self._verified_validator_set_for_epoch(epoch))
                for epoch in epochs
            }

            async def fetch_suffix(peer_id, host, port):
                history = []
                for epoch in epochs:
                    start = checkpoint_height + 1 if epoch == checkpoint_epoch else 0
                    first = await self.request(
                        peer_id, host, port, "treasury.recovery.history.get",
                        {"epoch": epoch, "start_height": start, "limit": limit}, timeout=30)
                    if (not isinstance(first, Mapping) or first.get("epoch") != epoch
                            or first.get("start_height") != start
                            or isinstance(first.get("tip_height"), bool)
                            or not isinstance(first.get("tip_height"), int)
                            or first["tip_height"] < -1):
                        raise P2PError("peer returned invalid certified suffix metadata")
                    tip = first["tip_height"]
                    if tip < start:
                        if first.get("certificates") != []:
                            raise P2PError("peer returned certificates below requested suffix range")
                        continue
                    page, expected_height = first, start
                    while True:
                        batch = page.get("certificates")
                        if not isinstance(batch, list) or not batch or len(batch) > limit:
                            raise P2PError("peer returned an incomplete certified suffix page")
                        for certificate in batch:
                            if (not isinstance(certificate, Mapping)
                                    or certificate.get("epoch") != epoch
                                    or certificate.get("height") != expected_height):
                                raise P2PError("certified suffix contains a gap or reordering")
                            verify_commit_certificate_for_members(certificate, validator_sets[epoch])
                            history.append(dict(certificate))
                            expected_height += 1
                        if expected_height > tip:
                            break
                        if len(batch) < limit:
                            raise P2PError("peer stopped before advertised certified suffix tip")
                        page = await self.request(
                            peer_id, host, port, "treasury.recovery.history.get",
                            {"epoch": epoch, "start_height": expected_height, "limit": limit},
                            timeout=30)
                        if (not isinstance(page, Mapping) or page.get("epoch") != epoch
                                or page.get("start_height") != expected_height
                                or page.get("tip_height") != tip):
                            raise P2PError("peer changed certified suffix metadata between pages")
                return history

            suffix_candidates = []
            source_addresses = {peer_id: (host, port) for peer_id, host, port in sources}
            for peer_id, _document in selected_snapshot_group:
                try:
                    host, port = source_addresses[peer_id]
                    suffix = await fetch_suffix(peer_id, host, port)
                    coordinates = tuple((item["epoch"], item["height"], item["value_hash"]) for item in suffix)
                    suffix_candidates.append((peer_id, coordinates, suffix))
                except Exception as exc:
                    source_errors[peer_id] = type(exc).__name__ + ": " + str(exc)[:200]
            suffix_groups = {}
            for item in suffix_candidates:
                suffix_groups.setdefault(item[1], []).append(item)
            selected_suffix_group = max(suffix_groups.values(), key=len, default=[])
            if len(selected_suffix_group) < min_sources:
                raise P2PError("matching snapshot peers did not provide the same complete certified suffix")

            from .treasury_fast_recovery import recover_treasury_from_snapshot
            from .treasury_recovery import TreasuryRecoveryError
            from .treasury_ledger import TreasuryLedger
            journal_path = self.treasury_ledger._store.path
            ledger_id = self.treasury_ledger.ledger_id
            try:
                result = recover_treasury_from_snapshot(
                    journal_path, self.treasury_snapshot_path,
                    ledger_id=ledger_id, snapshot_document=snapshot_document,
                    suffix_certificates=selected_suffix_group[0][2],
                    validator_sets=validator_sets,
                    rollback_anchor_verifier=rollback_anchor_verifier,
                    recovery_id=recovery_id,
                )
                rebuilt = TreasuryLedger(
                    ledger_id=ledger_id, storage_path=journal_path,
                    snapshot_path=self.treasury_snapshot_path,
                    snapshot_verifier=lambda snapshot_hash, cert:
                        self.verify_treasury_snapshot_certificate(snapshot_hash, cert),
                )
                self.treasury_ledger = rebuilt
                self.treasury_integrity_monitor.ledger = rebuilt
                checkpoint_and_suffix = [checkpoint] + selected_suffix_group[0][2]
                for certificate in checkpoint_and_suffix:
                    if certificate["epoch"] == active_epoch:
                        self.certificate_store.import_and_apply(certificate)
                    else:
                        self.certificate_store.store_historical(certificate, validator_sets[certificate["epoch"]])
                report = await self.treasury_integrity_monitor.run_once()
                result["matching_sources"] = sorted(item[0] for item in selected_snapshot_group)
                result["rejected_sources"] = source_errors
                result["post_recovery_audit"] = report
                result["quarantine_cleared"] = self.treasury_integrity_monitor.healthy
                return result
            except Exception as exc:
                self.treasury_integrity_monitor.invalidate(
                    "TREASURY_SNAPSHOT_FAST_RECOVERY_FAILED: " + str(exc))
                if isinstance(exc, TreasuryRecoveryError):
                    raise P2PError("snapshot fast recovery rejected: " + str(exc)) from exc
                raise P2PError("snapshot fast recovery or post-recovery audit failed: " + str(exc)) from exc


    async def submit_agent_device_enrollment(self, credential: Mapping[str, Any],
                                               identity_document: Mapping[str, Any],
                                               height: int) -> dict[str, Any]:
        self._require_bootstrap_ready()
        if self.consensus_engine is None:
            raise P2PError("BFT consensus is required for device enrollment")
        command = {"operation": "identity.device.enroll",
                   "credential": dict(credential),
                   "identity_document": dict(identity_document)}
        self.agent_device_registry.validate_consensus_command(
            self.consensus_engine.members.epoch, height, command, value_digest(command))
        return await self._submit_device_application_command(command, height)

    async def submit_agent_device_revocation(self, revocation: Mapping[str, Any],
                                              identity_document: Mapping[str, Any],
                                              height: int) -> dict[str, Any]:
        self._require_bootstrap_ready()
        if self.consensus_engine is None:
            raise P2PError("BFT consensus is required for device revocation")
        command = {"operation": "identity.device.revoke",
                   "revocation": dict(revocation),
                   "identity_document": dict(identity_document)}
        self.agent_device_registry.validate_consensus_command(
            self.consensus_engine.members.epoch, height, command, value_digest(command))
        return await self._submit_device_application_command(command, height)

    async def _submit_device_application_command(self, command: Mapping[str, Any],
                                                  height: int) -> dict[str, Any]:
        if isinstance(height, bool) or not isinstance(height, int) or height < 0:
            raise P2PError("height must be a non-negative integer")
        leader_id = self.consensus_engine.leader(self.consensus_engine._state(height)["view"])
        if not self.validator_retired and leader_id == self.consensus_engine.validator_id:
            outbound = self.consensus_engine.propose(height, dict(command))
            for item in outbound:
                if self.consensus_peers:
                    await self.broadcast(self.consensus_peers, "consensus.message", {"message": item})
            return {"submitted": True, "leader": leader_id, "outbound_count": len(outbound)}
        if leader_id not in self.consensus_peers:
            raise P2PError("current BFT leader is not configured as a consensus peer")
        peer_id = node_id_for_key(self.consensus_engine.members.validators[leader_id])
        if peer_id not in self.trusted_peers:
            raise P2PError("current BFT leader P2P identity is not pinned")
        host, port = self.consensus_peers[leader_id]
        result = await self.request(peer_id, host, port, "consensus.propose",
                                    {"height": height, "value": dict(command)})
        return {"submitted": True, "leader": leader_id, "result": result}

    async def check_agent_device_bft_status(self, peer_id: str, host: str,
                                            port: int, one_id: str,
                                            device_id: str) -> dict[str, Any]:
        self._require_bootstrap_ready()
        return await self.request(peer_id, host, port, "agent.device.status",
                                  {"one_id": one_id, "device_id": device_id})

    async def publish_agent_messaging_key(self, peer_id: str, host: str, port: int,
                                          bundle: Mapping[str, Any],
                                          identity_document: Mapping[str, Any]) -> dict[str, Any]:
        self._require_bootstrap_ready()
        return await self.request(peer_id, host, port, "agent.messaging-key.publish",
                                  {"bundle": dict(bundle), "identity_document": dict(identity_document)})

    async def fetch_agent_messaging_key(self, peer_id: str, host: str, port: int,
                                        one_id: str) -> dict[str, Any] | None:
        self._require_bootstrap_ready()
        result = await self.request(peer_id, host, port, "agent.messaging-key.get",
                                    {"one_id": one_id})
        return result.get("result")

    async def enqueue_device_history_envelope(
            self, identity_document: Mapping[str, Any],
            sender_device_credential: Mapping[str, Any],
            recipient_device_credential: Mapping[str, Any],
            envelope: Mapping[str, Any],
            peers: Mapping[str, tuple[str, int]],
            min_replicas: int = 2) -> dict[str, Any]:
        """Persist and replicate an E2EE envelope to the recipient device's private history stream."""
        self._require_bootstrap_ready()
        if self.consensus_engine is None or self.certificate_store is None:
            raise P2PError("BFT and finalized certificate archive are required for device history")
        await self.require_fresh_bft_state()
        from .agent_double_ratchet import verify_device_credential
        one_id = identity_document.get("one_id") if isinstance(identity_document, Mapping) else None
        if not isinstance(one_id, str) or self.registry.get_current(one_id) != dict(identity_document):
            raise P2PError("device history requires the current BFT-registered ONE ID")
        for credential in (sender_device_credential, recipient_device_credential):
            if (not verify_device_credential(credential, identity_document)
                    or credential.get("one_id") != one_id):
                raise P2PError("history devices must have valid credentials under the same ONE ID")
            state = self.agent_device_registry.require_active(one_id, credential["device_id"])
            if state.get("credential") != dict(credential):
                raise P2PError("history device credential is not the active BFT registry version")
        if not isinstance(envelope, Mapping):
            raise P2PError("history envelope must be a mapping")
        if (envelope.get("sender_one_id") != one_id
                or envelope.get("recipient_one_id") != one_id
                or envelope.get("sender_device_id") != sender_device_credential["device_id"]
                or envelope.get("recipient_device_id") != recipient_device_credential["device_id"]
                or envelope.get("protocol") != "ocw-agent-double-ratchet"):
            raise P2PError("history envelope is not bound to the enrolled source and destination devices")
        session_id, sequence = envelope.get("session_id"), envelope.get("n")
        if not isinstance(session_id, str) or isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0:
            raise P2PError("history envelope has invalid session or message sequence")
        stream_id = "device-history:" + recipient_device_credential["device_id"]
        idempotency_key = f"{session_id}:{sender_device_credential['device_id']}:{sequence}"
        stored = self.enqueue_agent_message(one_id, stream_id, idempotency_key, dict(envelope))
        replication = await self.replicate_agent_messages_to_peers(
            peers, one_id, stream_id, min_replicas=min_replicas)
        return {"stored": stored, "replication": replication, "recipient_device_id": recipient_device_credential["device_id"]}

    async def recover_device_history_from_peer(
            self, peer_id: str, host: str, port: int,
            identity_document: Mapping[str, Any],
            device_credential: Mapping[str, Any],
            after_sequence: int = 0, limit: int = 100) -> dict[str, Any]:
        self._require_bootstrap_ready()
        if self.consensus_engine is None or self.certificate_store is None:
            raise P2PError("BFT and finalized certificate archive are required for device history")
        await self.require_fresh_bft_state()
        one_id, device_id = identity_document.get("one_id"), device_credential.get("device_id")
        if self.registry.get_current(one_id) != dict(identity_document):
            raise P2PError("history recovery requires the current BFT-registered ONE ID")
        from .agent_double_ratchet import verify_device_credential
        if (not verify_device_credential(device_credential, identity_document)
                or device_credential.get("one_id") != one_id):
            raise P2PError("history recovery device credential is invalid")
        state = self.agent_device_registry.require_active(one_id, device_id)
        if state.get("credential") != dict(device_credential):
            raise P2PError("history recovery device is not active at the supplied credential revision")
        stream_id = "device-history:" + device_id
        result = await self.request(
            peer_id, host, port, "agent.delivery.export",
            {"one_id": one_id, "stream_id": stream_id, "after_sequence": after_sequence,
             "limit": limit, "device_credential": dict(device_credential),
             "identity_document": dict(identity_document)})
        imported = self.agent_delivery.import_batch(result.get("messages"))
        return {"peer_id": peer_id, **imported, "device_id": device_id}

    async def publish_agent_prekeys_to_peer(
            self, peer_id: str, host: str, port: int,
            bundle: Mapping[str, Any], identity_document: Mapping[str, Any]) -> dict[str, Any]:
        """Publish a signed public prekey bundle to a trusted BFT-current peer directory."""
        self._require_bootstrap_ready()
        if peer_id not in self.trusted_peers:
            raise P2PError("prekey publication requires an explicitly trusted peer")
        return await self.request(peer_id, host, port, "agent.prekey.publish", {
            "bundle": dict(bundle), "identity_document": dict(identity_document)})

    async def get_agent_prekeys_from_peer(
            self, peer_id: str, host: str, port: int, one_id: str) -> dict[str, Any] | None:
        """Fetch a recipient's signed prekey bundle from a trusted fresh-BFT peer."""
        self._require_bootstrap_ready()
        if peer_id not in self.trusted_peers:
            raise P2PError("prekey lookup requires an explicitly trusted peer")
        result = await self.request(peer_id, host, port, "agent.prekey.get", {"one_id": one_id})
        return result.get("result")

    async def claim_agent_prekey_from_peer(
            self, peer_id: str, host: str, port: int,
            claim_request: Mapping[str, Any]) -> dict[str, Any]:
        """Atomically claim a recipient one-time prekey at its authoritative directory peer."""
        self._require_bootstrap_ready()
        if peer_id not in self.trusted_peers:
            raise P2PError("prekey claim requires an explicitly trusted peer")
        return await self.request(peer_id, host, port, "agent.prekey.claim",
                                   dict(claim_request))

    def enqueue_agent_message(self, one_id: str, stream_id: str, idempotency_key: str,
                              payload: Mapping[str, Any]) -> dict[str, Any]:
        """Persist a message before attempting network delivery."""
        try:
            return self.agent_delivery.enqueue(one_id, stream_id, idempotency_key, payload)
        except Exception as exc:
            raise P2PError("agent message enqueue failed: " + str(exc)) from exc

    async def replicate_agent_batch_to_quorum(
            self, one_id: str, messages: list[Mapping[str, Any]],
            min_replicas: int = 2) -> dict[str, Any]:
        """Persist locally and require distinct trusted peer inbox receipts."""
        self._require_bootstrap_ready()
        if not isinstance(messages, list) or not messages or len(messages) > 100:
            raise P2PError("replication batch must contain 1..100 messages")
        if any(not isinstance(item, Mapping) or item.get("one_id") != one_id
               for item in messages):
            raise P2PError("replication batch contains another ONE ID")
        # consensus_peers is keyed by validator ID, while P2P.request and
        # trusted_peers are keyed by cryptographic node ID. Resolve the validator
        # key before selecting peers; comparing these two namespaces directly
        # silently drops every legitimate validator peer.
        engine = getattr(self, "consensus_engine", None)
        members = getattr(engine, "members", None) if engine is not None else None
        validators = getattr(members, "validators", {}) if members is not None else {}
        peers = {}
        for peer_ref, address in (self.consensus_peers or {}).items():
            if not isinstance(address, (tuple, list)) or len(address) != 2:
                continue
            if members is None:
                # Compatibility for isolated test harnesses and non-validator
                # relay nodes whose peer map is already keyed by pinned node ID.
                peer_id = peer_ref
            else:
                public_key = validators.get(peer_ref)
                if public_key is None:
                    continue
                peer_id = node_id_for_key(public_key)
            if peer_id == self.node_id or peer_id not in self.trusted_peers:
                continue
            peers[peer_id] = (address[0], address[1])
        if isinstance(min_replicas, bool) or not isinstance(min_replicas, int) or min_replicas < 2:
            raise P2PError("at least two independent replica acknowledgements are required")
        # Always retain the local durable copy before checking remote quorum.
        # A partition must delay delivery, never discard the queued ciphertext.
        local = self.agent_delivery.import_batch([dict(item) for item in messages])
        if len(peers) < min_replicas:
            raise P2PError("insufficient configured trusted peers for distributed replication; local inbox retained")
        async def send(peer_id: str, address: tuple[str, int]):
            try:
                result = await self.request(peer_id, address[0], address[1],
                                            "agent.delivery.import",
                                            {"messages": [dict(item) for item in messages]})
                return peer_id if result.get("accepted") == len(messages) else None
            except Exception:
                return None
        replies = await asyncio.gather(*(send(peer_id, address) for peer_id, address in peers.items()))
        replicas = sorted(peer_id for peer_id in replies if peer_id is not None)
        if len(replicas) < min_replicas:
            raise P2PError(
                f"local inbox retained batch but delivery is unconfirmed: "
                f"{len(replicas)} replica acknowledgements; {min_replicas} required")
        return {"accepted": local["accepted"], "replica_acks": len(replicas),
                "replicas": replicas, "required_replicas": min_replicas,
                "last_sequence": local["last_sequence"], "durable": True}

    async def replicate_agent_messages(self, peer_id: str, host: str, port: int,
                                       one_id: str, stream_id: str,
                                       after_sequence: int = 0, limit: int = 100) -> dict[str, Any]:
        """Push ordered pending messages to a pinned peer; response is the delivery ACK."""
        self._require_bootstrap_ready()
        messages = self.agent_delivery.pending(one_id, stream_id, after_sequence, limit)
        if not messages:
            return {"sent": 0, "acknowledged": 0, "last_sequence": after_sequence}
        try:
            result = await self.request(peer_id, host, port, "agent.delivery.import",
                                        {"messages": messages})
            if result.get("accepted") != len(messages):
                raise P2PError("peer did not acknowledge the complete message batch")
            for message in messages:
                self.agent_delivery.acknowledge(
                    one_id, stream_id, message["sequence"], message["payload_hash"])
            return {"sent": len(messages), "acknowledged": len(messages),
                    "last_sequence": messages[-1]["sequence"]}
        except Exception as exc:
            raise P2PError("agent message replication failed; outbox retained: " + str(exc)) from exc

    async def replicate_agent_messages_to_peers(
            self, peers: Mapping[str, tuple[str, int]], one_id: str, stream_id: str,
            min_replicas: int = 2, limit: int = 100) -> dict[str, Any]:
        """Replicate each ordered batch to a durable peer quorum before local ACK."""
        self._require_bootstrap_ready()
        if not isinstance(peers, Mapping) or not peers:
            raise P2PError("at least one trusted replication peer is required")
        if isinstance(min_replicas, bool) or not isinstance(min_replicas, int) or not 1 <= min_replicas <= len(peers):
            raise P2PError("min_replicas must fit the configured peer set")
        messages = self.agent_delivery.pending(one_id, stream_id, 0, limit)
        if not messages:
            return {"sent": 0, "replica_acks": 0, "acknowledged": 0}
        async def send(peer_id, address):
            try:
                result = await self.request(peer_id, address[0], address[1],
                                            "agent.delivery.import", {"messages": messages})
                if result.get("accepted") != len(messages):
                    raise P2PError("peer did not durably accept the complete batch")
                return peer_id, True
            except Exception:
                return peer_id, False
        results = await asyncio.gather(*(send(peer_id, address) for peer_id, address in peers.items()))
        successful = [peer_id for peer_id, ok in results if ok]
        if len(successful) < min_replicas:
            raise P2PError(
                f"message batch retained in local outbox: {len(successful)} replica acknowledgements; "
                f"{min_replicas} required")
        for message in messages:
            self.agent_delivery.acknowledge(
                one_id, stream_id, message["sequence"], message["payload_hash"])
        return {"sent": len(messages), "replica_acks": len(successful),
                "replicas": successful, "acknowledged": len(messages),
                "last_sequence": messages[-1]["sequence"]}

    async def deliver_agent_messages_to_peer(
            self, peer_id: str, host: str, port: int, one_id: str,
            stream_id: str, limit: int = 100) -> dict[str, Any]:
        """Deliver pending ciphertext to a trusted peer and acknowledge only its durable inbox receipt."""
        self._require_bootstrap_ready()
        if peer_id not in self.trusted_peers:
            raise P2PError("message delivery requires an explicitly trusted peer")
        messages = self.agent_delivery.pending(one_id, stream_id, 0, limit)
        delivered = []
        for message in messages:
            receipt = await self.request(
                peer_id, host, port, "agent.delivery.receive", {"message": message})
            ack = receipt.get("ack")
            if (receipt.get("accepted") is not True or not isinstance(ack, Mapping)
                    or ack.get("sequence") != message["sequence"]
                    or ack.get("payload_hash") != message["payload_hash"]):
                raise P2PError("recipient peer returned no matching durable inbox receipt")
            self.agent_delivery.acknowledge(
                one_id, stream_id, message["sequence"], message["payload_hash"])
            delivered.append(message["sequence"])
        return {"delivered": len(delivered), "sequences": delivered,
                "receipt_type": "durable_peer_inbox"}

    async def recover_agent_messages_from_peer(self, peer_id: str, host: str, port: int,
                                               one_id: str, stream_id: str,
                                               after_sequence: int = 0,
                                               limit: int = 100) -> dict[str, Any]:
        """Recover a peer's replicated stream after failover, preserving sequence and hashes."""
        self._require_bootstrap_ready()
        try:
            result = await self.request(
                peer_id, host, port, "agent.delivery.export",
                {"one_id": one_id, "stream_id": stream_id,
                 "after_sequence": after_sequence, "limit": limit})
            imported = self.agent_delivery.import_batch(result.get("messages"))
            return {"peer_id": peer_id, **imported}
        except Exception as exc:
            raise P2PError("agent message recovery failed: " + str(exc)) from exc

    async def synchronize_from_peer(self, peer_id: str, host: str, port: int,
                                     start_height: int | None = None, limit: int = 100) -> int:
        if self.certificate_store is None:
            raise P2PError("this node has no BFT certificate archive configured")
        try:
            return await async_sync_from_peer(
                self.certificate_store, self, peer_id, host, port, start_height, limit
            )
        except CommitCertificateError as exc:
            raise P2PError("verified anti-entropy failed: " + str(exc)) from exc

    async def broadcast(self, peers: Mapping[str, tuple[str, int]],
                        message_type: str, payload: Mapping[str, Any], timeout: float = 10):
        genesis_bootstrap_message = (
            message_type == "consensus.message"
            and self.genesis_finalization_store is not None
            and not self.genesis_finalization_store.is_finalized
        )
        if not genesis_bootstrap_message:
            self._require_bootstrap_ready()
        async def send(peer_id, address):
            try:
                result = await self.request(peer_id, address[0], address[1], message_type, payload, timeout)
                return {"ok": True, "result": result}
            except Exception as exc:
                return {"ok": False, "error": type(exc).__name__}
        pairs = await asyncio.gather(*(send(peer_id, address) for peer_id, address in peers.items()))
        return dict(zip(peers.keys(), pairs))
