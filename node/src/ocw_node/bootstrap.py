"""Unified, fail-closed bootstrap admission for ONE COMMON WORLD nodes.

The coordinator orchestrates the existing validator-epoch, checkpoint, Registry,
Rules Engine, Census, Governance and BFT certificate components. It is not a new
consensus mechanism: every imported object is verified by its owning subsystem.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

import rfc8785

from .bft import BFTObserverContext
from .commit_sync import verify_commit_certificate_for_members
from .epoch_transition import validator_set_hash
from .state_checkpoint import _validate_snapshot_contents, export_snapshot
from .treasury_security import TreasurySecurityError, audit_replica_attestations
from .p2p import node_id_for_key


BOOTSTRAP_PROTOCOL = "ocw-unified-node-bootstrap"
BOOTSTRAP_VERSION = "0.1.0"
STAGES = (
    "trust_anchor",
    "validator_epochs",
    "checkpoint",
    "registry",
    "ruleset_history",
    "census",
    "governance",
    "finality",
    "multi_source_verification",
    "treasury_replica_audit",
    "admitted",
)


class BootstrapError(RuntimeError):
    """Bootstrap failed; the node must remain quarantined."""


@dataclass
class BootstrapReport:
    protocol: str
    protocol_version: str
    status: str
    completed_stages: list[str] = field(default_factory=list)
    checkpoint_epoch: int | None = None
    checkpoint_height: int | None = None
    ruleset_revision: int | None = None
    ruleset_hash: str | None = None
    validator_epoch: int | None = None
    registry_state_root: str | None = None
    census_certificates: int = 0
    governance_proposals: int = 0
    finalized_decisions: int = 0
    node_role: str | None = None
    error: str | None = None
    multi_source_validator_ids: list[str] = field(default_factory=list)
    multi_source_state_commitment: str | None = None
    validator_independence: dict[str, Any] | None = None
    treasury_audit_status: str | None = None
    treasury_audit_validators: list[str] = field(default_factory=list)
    treasury_state_commitment: dict[str, Any] | None = None
    treasury_audit_height: int | None = None
    genesis_trust_digest: str | None = None


class UnifiedNodeBootstrap:
    """Sequentially synchronize and verify a joining node before enabling participation.

    The joining node must be constructed with:
      * a pinned P2P trust set and configured consensus peer addresses;
      * an EpochTransitionStore rooted in the operator-pinned genesis set;
      * a fresh Registry;
      * a Rules Engine rooted in the operator-pinned genesis ruleset;
      * a Census manager using that Rules Engine (its checkpoint manager is
        attached after the BFT engine is created);
      * a GovernanceStore using the same Registry, Census manager and Rules Engine.

    By default the coordinator creates a verification-only BFTObserverContext,
    allowing ordinary non-validator nodes to join. An optional engine_factory
    may instead return a fresh BFTStateMachine when this node is a validator.
    """

    def __init__(
        self,
        node,
        peer_id: str,
        host: str,
        port: int,
        checkpoint_epoch: int,
        checkpoint_height: int,
        engine_factory: Callable[[Any], Any] | None = None,
        *,
        expected_genesis_validator_set_hash: str | None = None,
        expected_genesis_ruleset_hash: str | None = None,
        require_tls: bool = True,
        governance_page_size: int = 50,
        certificate_batch_size: int = 100,
        multi_source_verifier=None,
        treasury_audit_timeout: float = 10.0,
        genesis_trust_manifest: Mapping[str, Any] | None = None,
        genesis_trust_public_key: str | None = None,
        genesis_ceremony_certificate: Mapping[str, Any] | None = None,
        expected_genesis_ceremony_digest: str | None = None,
    ):
        self.node = node
        self.peer_id = peer_id
        self.host = host
        self.port = port
        self.checkpoint_epoch = checkpoint_epoch
        self.checkpoint_height = checkpoint_height
        self.engine_factory = engine_factory
        self.expected_genesis_validator_set_hash = expected_genesis_validator_set_hash
        self.expected_genesis_ruleset_hash = expected_genesis_ruleset_hash
        self.require_tls = require_tls
        self.governance_page_size = governance_page_size
        self.certificate_batch_size = certificate_batch_size
        self.multi_source_verifier = multi_source_verifier
        self.treasury_audit_timeout = treasury_audit_timeout
        self.genesis_trust_manifest = genesis_trust_manifest
        self.genesis_trust_public_key = genesis_trust_public_key
        self.genesis_ceremony_certificate = genesis_ceremony_certificate
        self.expected_genesis_ceremony_digest = expected_genesis_ceremony_digest
        self.report = BootstrapReport(
            BOOTSTRAP_PROTOCOL, BOOTSTRAP_VERSION, "quarantined",
            checkpoint_epoch=checkpoint_epoch, checkpoint_height=checkpoint_height,
        )
        self._governance_bundles: list[dict[str, Any]] = []
        self._governance_state_hash: str | None = None

    def _stage(self, stage: str) -> None:
        self.node.bootstrap_stage = stage

    def _complete(self, stage: str) -> None:
        self.report.completed_stages.append(stage)

    def _require_configuration(self) -> None:
        node = self.node
        if node.epoch_store is None:
            raise BootstrapError("EpochTransitionStore is required")
        if node.rules_engine is None or node.governance_store is None:
            raise BootstrapError("Rules Engine and Governance Store must be configured before bootstrap")
        census = node.governance_store.census_manager
        if census is None or census.rules_engine is not node.rules_engine:
            raise BootstrapError("Governance and Census must share the configured Rules Engine")
        if node.governance_store.registry is not node.registry:
            raise BootstrapError("Governance and P2P must share the same ONE ID Registry")
        if node.governance_store.rules_engine is not node.rules_engine:
            raise BootstrapError("Governance and P2P must share the same Rules Engine")
        if self.peer_id not in node.trusted_peers:
            raise BootstrapError("bootstrap peer is not in the local P2P trust pinset")
        if not isinstance(self.host, str) or not self.host or isinstance(self.port, bool) or not 1 <= self.port <= 65535:
            raise BootstrapError("invalid bootstrap peer address")
        if any(isinstance(x, bool) or not isinstance(x, int) or x < 0
               for x in (self.checkpoint_epoch, self.checkpoint_height)):
            raise BootstrapError("invalid checkpoint epoch or height")
        if not isinstance(self.require_tls, bool):
            raise BootstrapError("require_tls must be boolean")
        for label, digest in (
            ("genesis validator-set", self.expected_genesis_validator_set_hash),
            ("genesis Ruleset", self.expected_genesis_ruleset_hash),
        ):
            if (not isinstance(digest, str) or len(digest) != 64
                    or any(char not in "0123456789abcdef" for char in digest)):
                raise BootstrapError("operator-pinned " + label + " hash is mandatory and must be lowercase SHA-256")
        if self.require_tls and (
            not isinstance(self.genesis_ceremony_certificate, Mapping)
            or not isinstance(self.expected_genesis_ceremony_digest, str)
            or len(self.expected_genesis_ceremony_digest) != 64
            or any(ch not in "0123456789abcdef" for ch in self.expected_genesis_ceremony_digest)
        ):
            raise BootstrapError("production bootstrap requires the unanimous Genesis ceremony certificate and its independently pinned digest")
        if self.require_tls and (
            not isinstance(self.genesis_trust_manifest, Mapping)
            or not isinstance(self.genesis_trust_public_key, str)
        ):
            raise BootstrapError("production bootstrap requires a signed Genesis Trust manifest and an out-of-band pinned authority public key")
        if self.require_tls and (
            node.client_ssl_context is None or node.server_ssl_context is None
        ):
            raise BootstrapError("production bootstrap requires both P2P client and server TLS contexts")
        if (self.multi_source_verifier is None
                or not callable(getattr(self.multi_source_verifier, "verify", None))
                or not callable(getattr(self.multi_source_verifier, "verify_evidence", None))
                or not callable(getattr(
                    getattr(self.multi_source_verifier, "independence_assessor", None),
                    "assess", None
                ))):
            raise BootstrapError("a configured MultiSourceStateVerifier is mandatory for bootstrap admission")
        if self.engine_factory is not None and not callable(self.engine_factory):
            raise BootstrapError("engine_factory must be callable when supplied")
        if (isinstance(self.treasury_audit_timeout, bool)
                or not isinstance(self.treasury_audit_timeout, (int, float))
                or self.treasury_audit_timeout <= 0):
            raise BootstrapError("Treasury audit timeout must be positive")
        if node.treasury_ledger is None:
            raise BootstrapError("Treasury Ledger is mandatory for Unified Node Bootstrap")
        if not 1 <= self.governance_page_size <= 100 or not 1 <= self.certificate_batch_size <= 100:
            raise BootstrapError("invalid bootstrap page/batch size")

    async def _sync_governance_pages(self) -> list[dict[str, Any]]:
        offset = 0
        total = None
        state_hash = None
        bundles: list[dict[str, Any]] = []
        while total is None or offset < total:
            response = await self.node.request(
                self.peer_id, self.host, self.port, "governance.sync",
                {"limit": self.governance_page_size, "offset": offset},
            )
            page = response.get("proposals")
            page_total = response.get("total_count")
            if (not isinstance(page, list) or len(page) > self.governance_page_size
                    or isinstance(page_total, bool) or not isinstance(page_total, int)
                    or page_total < 0 or response.get("offset") != offset):
                raise BootstrapError("peer returned an invalid Governance page")
            page_hash = response.get("state_hash")
            if not isinstance(page_hash, str) or len(page_hash) != 64:
                raise BootstrapError("Governance page has no valid state commitment")
            if total is None:
                total = page_total
                state_hash = page_hash
            elif page_total != total or page_hash != state_hash:
                raise BootstrapError("Governance state changed during bootstrap pagination")
            expected = min(self.governance_page_size, max(0, total - offset))
            if len(page) != expected:
                raise BootstrapError("Governance pagination contains a gap or incomplete page")
            for bundle in page:
                if not isinstance(bundle, Mapping):
                    raise BootstrapError("Governance page contains a non-object bundle")
                bundles.append(dict(bundle))
            offset += len(page)
            if not page:
                break
        self._governance_state_hash = state_hash
        return bundles

    async def _sync_post_checkpoint_certificates(self) -> int:
        store = self.node.certificate_store
        imported = 0
        while True:
            start = store.next_missing_height()
            response = await self.node.request(
                self.peer_id, self.host, self.port, "consensus.sync.request",
                {"start_height": start, "limit": self.certificate_batch_size},
            )
            certificates = response.get("certificates")
            if not isinstance(certificates, list) or len(certificates) > self.certificate_batch_size:
                raise BootstrapError("peer returned an invalid BFT certificate batch")
            if not certificates:
                break
            expected = start
            for certificate in certificates:
                if not isinstance(certificate, Mapping) or certificate.get("height") != expected:
                    raise BootstrapError("BFT certificate history has a gap or is out of order")
                store.import_and_apply(certificate)
                expected += 1
            imported += len(certificates)
            if len(certificates) < self.certificate_batch_size:
                break
        return imported

    async def _verify_historical_decisions(self) -> int:
        node = self.node
        ledger = node.decision_ledger
        if ledger is None:
            raise BootstrapError("Constitutional Decision Ledger is not configured")
        finalized_count = 0
        for bundle in self._governance_bundles:
            if bundle.get("state") not in {"accepted", "rejected"}:
                continue
            proposal = bundle.get("proposal", {})
            proposal_id = proposal.get("proposal_id")
            if not isinstance(proposal_id, str):
                raise BootstrapError("closed Governance bundle has no proposal ID")
            current = ledger.get(proposal_id)
            if current is None:
                response = await node.request(
                    self.peer_id, self.host, self.port, "governance.finalized.get",
                    {"proposal_id": proposal_id},
                )
                finalized = response.get("finalized")
                certificate = response.get("commit_certificate")
                if not isinstance(finalized, Mapping) or not isinstance(certificate, Mapping):
                    raise BootstrapError("closed Governance decision has no BFT finality certificate")
                epoch = certificate.get("epoch")
                members = node._verified_validator_set_for_epoch(epoch)
                verify_commit_certificate_for_members(certificate, members)
                expected_command = ledger.command_for(finalized.get("bundle", {}))
                if (certificate.get("height") != finalized.get("height")
                        or certificate.get("value_hash") != finalized.get("command_hash")
                        or certificate.get("value") != expected_command):
                    raise BootstrapError("BFT certificate does not bind the requested Governance decision")
                ledger.apply_consensus_command(
                    certificate["epoch"], certificate["height"],
                    expected_command, certificate["value_hash"],
                )
                current = ledger.get(proposal_id)
            if (current is None or current["bundle"] != bundle
                    or current["decision_hash"] != hashlib.sha256(
                        rfc8785.dumps(dict(bundle["decision"]))).hexdigest()):
                raise BootstrapError("Governance decision ledger does not match the certified proposal bundle")
            finalized_count += 1
        return finalized_count

    async def _audit_treasury_replicas(self, members) -> dict[str, Any]:
        node = self.node
        ledger = node.treasury_ledger
        nonce = __import__("secrets").token_urlsafe(32)
        certificate_store = node.certificate_store
        if certificate_store is None:
            raise BootstrapError("Treasury audit requires the synchronized BFT certificate archive")
        audit_height = max(self.checkpoint_height, certificate_store.next_missing_height() - 1)
        attestations: list[dict[str, Any]] = []
        unavailable: list[str] = []
        local_validator_id = getattr(node.consensus_engine, "validator_id", None)
        if local_validator_id is None:
            local_validator_id = next((vid for vid, key in members.validators.items()
                                       if node_id_for_key(key) == node.node_id), None)
        local_provider = getattr(node, "treasury_replica_attestation_provider", None)

        for validator_id, public_key in members.validators.items():
            if validator_id == local_validator_id and callable(local_provider):
                try:
                    item = local_provider(members.epoch, audit_height, nonce)
                    if hasattr(item, "__await__"):
                        item = await item
                    if isinstance(item, Mapping):
                        attestations.append(dict(item))
                except Exception:
                    unavailable.append(validator_id)
                continue
            peer_id = node_id_for_key(public_key)
            address = node.consensus_peers.get(validator_id)
            if not isinstance(address, (tuple, list)) or len(address) != 2 or peer_id not in node.trusted_peers:
                unavailable.append(validator_id)
                continue
            try:
                response = await node.request(
                    peer_id, address[0], address[1], "treasury.replica.attestation.get",
                    {"epoch": members.epoch, "height": audit_height, "nonce": nonce},
                    timeout=self.treasury_audit_timeout,
                )
                item = response.get("attestation")
                if not isinstance(item, Mapping) or item.get("validator_id") != validator_id:
                    unavailable.append(validator_id)
                    continue
                attestations.append(dict(item))
            except Exception:
                unavailable.append(validator_id)

        try:
            report = audit_replica_attestations(
                attestations, members, nonce, audit_height, ledger.ledger_id,
            )
        except TreasurySecurityError as exc:
            raise BootstrapError("Treasury replica audit failed: " + str(exc)) from exc
        if report.get("accepted") is not True or report.get("status") != "quorum_consistent":
            raise BootstrapError(
                "Treasury replica audit rejected: " + str(report.get("status"))
                + "; quorum=" + str(report.get("quorum_required"))
                + "; valid=" + str(len(report.get("matching_validators", [])))
            )
        local_state_hash = "sha256:" + hashlib.sha256(
            rfc8785.dumps(ledger.export_snapshot_state())).hexdigest()
        commitment = report.get("state_commitment")
        if (not isinstance(commitment, Mapping)
                or commitment.get("sequence") != ledger._sequence_base + len(ledger.journal)
                or commitment.get("last_hash") != ledger.last_hash
                or commitment.get("state_hash") != local_state_hash):
            raise BootstrapError("local Treasury Ledger differs from the independently attested validator quorum")
        report["height"] = audit_height
        report["local_state_hash"] = local_state_hash
        report["unavailable_validators"] = sorted(unavailable)
        return report

    async def run(self) -> BootstrapReport:

        node = self.node
        pre_quarantined = (getattr(node, "bootstrap_required", False) is True
                           and getattr(node, "bootstrap_ready", True) is False)
        node.bootstrap_required = True
        node.bootstrap_ready = False
        node.bootstrap_stage = "quarantined"
        node._bootstrap_in_progress = True
        self.report.status = "quarantined"
        try:
            if not pre_quarantined:
                raise BootstrapError(
                    "construct P2PNode with require_bootstrap=True before exposing its server"
                )
            self._require_configuration()

            self._stage("trust_anchor")
            if self.genesis_trust_manifest is not None or self.genesis_trust_public_key is not None:
                from .genesis_trust import GenesisTrustError, verify_genesis_trust
                try:
                    trusted = verify_genesis_trust(
                        self.genesis_trust_manifest, self.genesis_trust_public_key
                    )
                except (GenesisTrustError, TypeError, ValueError) as exc:
                    raise BootstrapError("signed Genesis Trust verification failed: " + str(exc)) from exc
                if (trusted.validator_set_hash != self.expected_genesis_validator_set_hash
                        or trusted.ruleset_hash != self.expected_genesis_ruleset_hash):
                    raise BootstrapError("signed Genesis Trust hashes do not match local operator-pinned configuration")
                self.report.genesis_trust_digest = trusted.manifest_digest
                from .genesis_ceremony import GenesisCeremonyError, verify_genesis_ceremony_certificate
                try:
                    ceremony = verify_genesis_ceremony_certificate(
                        self.genesis_ceremony_certificate,
                        self.expected_genesis_ceremony_digest,
                    )
                except (GenesisCeremonyError, TypeError, ValueError) as exc:
                    raise BootstrapError("unanimous Genesis ceremony verification failed: " + str(exc)) from exc
                if (ceremony["genesis_hash"] != trusted.genesis_hash
                        or self.genesis_ceremony_certificate["genesis"]["validator_set_hash"] != trusted.validator_set_hash
                        or self.genesis_ceremony_certificate["genesis"]["ruleset_hash"] != trusted.ruleset_hash
                        or self.genesis_ceremony_certificate["genesis"]["original_creator_one_id"] != trusted.original_creator_one_id):
                    raise BootstrapError("Genesis Trust manifest and unanimous ceremony certificate disagree")
                self.report.genesis_ceremony_digest = ceremony["proposal_digest"]
            elif self.require_tls:
                raise BootstrapError("production bootstrap cannot proceed without Genesis Trust")
            genesis_hash = validator_set_hash(node.epoch_store.genesis_set)
            if genesis_hash != self.expected_genesis_validator_set_hash:
                raise BootstrapError("operator-pinned genesis validator-set hash mismatch")
            genesis_ruleset_hash = node.rules_engine.history()[0]["ruleset_hash"]
            if genesis_ruleset_hash != self.expected_genesis_ruleset_hash:
                raise BootstrapError("operator-pinned genesis Ruleset hash mismatch")
            self._complete("trust_anchor")

            self._stage("validator_epochs")
            await node.synchronize_epoch_from_peer(self.peer_id, self.host, self.port)
            if node.epoch_store.latest_set.epoch != self.checkpoint_epoch:
                raise BootstrapError("trusted validator epoch chain does not reach the checkpoint epoch")
            members = node.epoch_store.validator_set_for_epoch(self.checkpoint_epoch)
            for transition in node.epoch_store.export_anchored_chain():
                if transition["commit_certificate"] is None:
                    raise BootstrapError("validator epoch transition is missing its old-set BFT anchor")
            self.report.validator_epoch = members.epoch
            self._complete("validator_epochs")

            self._stage("checkpoint")
            if node.consensus_engine is not None:
                raise BootstrapError("bootstrap requires a fresh BFT engine; an existing engine is unsafe")
            engine = (self.engine_factory(members) if self.engine_factory is not None
                      else BFTObserverContext(
                          members, node.state_db + ".bootstrap-observer.sqlite3"))
            node.attach_consensus_engine(engine, self.checkpoint_height, epoch=self.checkpoint_epoch)
            self.report.node_role = "validator" if getattr(engine, "is_validator", True) else "observer"
            census = node.governance_store.census_manager
            census.checkpoint_manager = node.checkpoint_manager
            if hasattr(node, "configure_validator_attestation_service"):
                node.configure_validator_attestation_service()
            if not await node.synchronize_checkpoint_from_peer(
                self.peer_id, self.host, self.port,
                self.checkpoint_epoch, self.checkpoint_height,
            ):
                raise BootstrapError("checkpoint package was not imported")
            self._complete("checkpoint")

            self._stage("registry")
            snapshot = export_snapshot(node.registry, self.checkpoint_epoch, self.checkpoint_height)
            _validate_snapshot_contents(snapshot)
            package = node.checkpoint_manager.get_package(self.checkpoint_epoch, self.checkpoint_height)
            if snapshot["state_root"] != package["certificate"]["state_root"]:
                raise BootstrapError("imported ONE ID Registry differs from the certified checkpoint")
            self.report.registry_state_root = snapshot["state_root"]
            self._complete("registry")

            self._stage("ruleset_history")
            await node.synchronize_ruleset_history_from_peer(
                self.peer_id, self.host, self.port,
            )
            node.rules_engine.require_bootstrap_verified()
            self.report.ruleset_revision = node.rules_engine.active_revision
            self.report.ruleset_hash = node.rules_engine.active_hash
            self._complete("ruleset_history")

            self._stage("census")
            self._governance_bundles = await self._sync_governance_pages()
            census_count = 0
            for bundle in self._governance_bundles:
                attachment = bundle.get("census")
                if attachment is None:
                    if bundle.get("state") != "discussion":
                        raise BootstrapError("voting-stage Governance bundle is missing its Census attachment")
                    continue
                node.governance_store.census_manager.store(
                    attachment["certificate"], attachment["entries"],
                    attachment["checkpoint_certificate"],
                )
                census_count += 1
            self.report.census_certificates = census_count
            self._complete("census")

            self._stage("governance")
            for bundle in self._governance_bundles:
                node.governance_store.import_proposal_bundle(bundle)
            if (self._governance_state_hash is None
                    or node.governance_store.state_hash() != self._governance_state_hash):
                raise BootstrapError("imported Governance state does not match the peer's committed state hash")
            self.report.governance_proposals = len(self._governance_bundles)
            # Every transition must have a ratified Governance authorization under
            # the now-complete historical Rules Engine and Census.
            for package in node.epoch_store.export_anchored_chain():
                transition = package["transition_certificate"]["transition"]
                authorization = package["governance_bundle"]
                if not isinstance(authorization, Mapping):
                    raise BootstrapError("validator epoch transition has no constitutional authorization")
                node.governance_store.verify_governed_validator_transition(authorization, transition)
            self._complete("governance")

            self._stage("finality")
            await self._sync_post_checkpoint_certificates()
            self.report.finalized_decisions = await self._verify_historical_decisions()
            for package in node.epoch_store.export_anchored_chain():
                proposal_id = package["governance_bundle"]["proposal"]["proposal_id"]
                if node.decision_ledger.get(proposal_id) is None:
                    raise BootstrapError("validator-set authorization is not BFT-finalized in the decision ledger")
            self._complete("finality")

            self._stage("multi_source_verification")
            checkpoint_package = node.checkpoint_manager.get_package(
                self.checkpoint_epoch, self.checkpoint_height,
            )
            checkpoint_certificate = checkpoint_package.get("certificate")
            if not isinstance(checkpoint_certificate, Mapping):
                raise BootstrapError("locally imported checkpoint certificate is unavailable")
            verification = await self.multi_source_verifier.verify(
                expected_epoch=self.checkpoint_epoch,
                expected_height=self.checkpoint_height,
                checkpoint_certificate=checkpoint_certificate,
                evidence={
                    "checkpoint_package": checkpoint_package,
                    "registry_state_root": self.report.registry_state_root,
                    "ruleset_revision": self.report.ruleset_revision,
                    "ruleset_hash": self.report.ruleset_hash,
                    "validator_epoch": self.report.validator_epoch,
                    "governance_state_hash": node.governance_store.state_hash(),
                    "governance_proposal_count": self.report.governance_proposals,
                    "census_certificate_count": self.report.census_certificates,
                    "finalized_decisions": self.report.finalized_decisions,
                },
            )
            if (not isinstance(verification, Mapping)
                    or verification.get("status") != "verified"
                    or verification.get("epoch") != self.checkpoint_epoch
                    or verification.get("height") != self.checkpoint_height
                    or not isinstance(verification.get("validator_ids"), list)
                    or any(not isinstance(item, str) or not item for item in verification["validator_ids"])
                    or len(set(verification["validator_ids"])) < getattr(
                        self.multi_source_verifier.validator_set, "quorum_size", 1
                    )
                    or not isinstance(verification.get("state_commitment"), str)
                    or len(verification["state_commitment"]) != 64
                    or any(ch not in "0123456789abcdef" for ch in verification["state_commitment"])
                    or not isinstance(verification.get("independence"), Mapping)
                    or verification["independence"].get("status") != "independent"
                    or verification["independence"].get("validator_ids") != sorted(set(verification["validator_ids"]))):
                raise BootstrapError("multi-source verification did not return a valid distinct-validator quorum")
            self.report.multi_source_validator_ids = sorted(set(verification["validator_ids"]))
            self.report.multi_source_state_commitment = verification.get("state_commitment")
            self.report.validator_independence = dict(verification["independence"])
            self._complete("multi_source_verification")

            self._stage("treasury_replica_audit")
            treasury_audit = await self._audit_treasury_replicas(members)
            self.report.treasury_audit_status = treasury_audit["status"]
            self.report.treasury_audit_validators = treasury_audit["matching_validators"]
            self.report.treasury_state_commitment = treasury_audit["state_commitment"]
            self.report.treasury_audit_height = treasury_audit["height"]
            self._complete("treasury_replica_audit")

            self._stage("admitted")
            # Re-resolve every validator epoch with constitutional authorizations enabled.
            node._bootstrap_in_progress = False
            for package in node.epoch_store.export_anchored_chain():
                epoch = package["transition_certificate"]["transition"]["to_epoch"]
                node._verified_validator_set_for_epoch(epoch)
            if not node.rules_engine.bootstrap_verified:
                raise BootstrapError("Rules Engine readiness was lost during bootstrap")
            node.bootstrap_ready = True
            node.bootstrap_stage = "admitted"
            self.report.status = "admitted"
            self._complete("admitted")
            return self.report
        except Exception as exc:
            node.bootstrap_ready = False
            node.bootstrap_stage = "quarantined"
            self.report.status = "quarantined"
            self.report.error = f"{type(exc).__name__}: {str(exc)}"
            raise BootstrapError(self.report.error) from exc
        finally:
            node._bootstrap_in_progress = False
