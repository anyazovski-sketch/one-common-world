import asyncio
import hashlib
from types import SimpleNamespace

import pytest

import ocw_node.bootstrap as bootstrap_module
from ocw_node.bootstrap import BootstrapError, UnifiedNodeBootstrap
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.epoch_transition import validator_set_hash
from ocw_node.p2p import node_id_for_key
from ocw_node.treasury_security import ExternalEd25519Signer, create_replica_attestation


class FakeEpochStore:
    def __init__(self, members):
        self.genesis_set = members
        self.latest_set = members

    def validator_set_for_epoch(self, epoch):
        assert epoch == self.genesis_set.epoch
        return self.genesis_set

    def export_anchored_chain(self):
        return []


class FakeRules:
    def __init__(self):
        self.bootstrap_verified = False
        self.active_revision = 1
        self.active_hash = "a" * 64

    def history(self):
        return [{"revision": 1, "ruleset_hash": self.active_hash}]

    def require_bootstrap_verified(self):
        assert self.bootstrap_verified


class FakeCensus:
    def __init__(self, rules):
        self.rules_engine = rules
        self.checkpoint_manager = None
        self.stored = []

    def store(self, certificate, entries, checkpoint):
        self.stored.append((certificate, entries, checkpoint))


class FakeGovernance:
    def __init__(self, registry, rules, census):
        self.registry = registry
        self.rules_engine = rules
        self.census_manager = census
        self.imported = []

    def import_proposal_bundle(self, bundle):
        self.imported.append(bundle)
        return True

    def verify_governed_validator_transition(self, bundle, transition):
        return True

    def state_hash(self):
        return hashlib.sha256(b"OCW-GOVERNANCE-STATE-V1\\n").hexdigest()


class FakeCertificateStore:
    def next_missing_height(self):
        return 8


class FakeDecisionLedger:
    def get(self, proposal_id):
        return None


class FakeIndependenceAssessor:
    async def assess(self, *, epoch, height, validator_ids):
        return {"status": "independent", "validator_ids": validator_ids}


class FakeMultiSourceVerifier:
    validator_set = SimpleNamespace(quorum_size=1)
    verify_evidence = staticmethod(lambda evidence: True)
    independence_assessor = FakeIndependenceAssessor()

    async def verify(self, *, expected_epoch, expected_height, checkpoint_certificate, evidence):
        return {"status": "verified", "epoch": expected_epoch, "height": expected_height,
                "validator_ids": ["v0"], "state_commitment": "c" * 64,
                "independence": {"status": "independent", "validator_ids": ["v0"]}}


class FakeNode:
    def __init__(self, tmp_path, rules_fail=False):
        private, _ = generate_keypair()
        self.private_key = private
        self.node_id = node_id_for_key(private.public_key())
        self.members = ValidatorSet(0, {"v0": private.public_key()}, 0)
        class FakeTreasuryLedger:
            ledger_id = "ocw:treasury:one"
            _sequence_base = 0
            journal = []
            last_hash = "sha256:" + "0" * 64
            def export_snapshot_state(self):
                return {"balances": {}, "reservations": {}, "payments": {}}
        self.treasury_ledger = FakeTreasuryLedger()
        signer = ExternalEd25519Signer(private.public_key(), private.sign)
        self.treasury_replica_attestation_provider = lambda epoch, height, nonce: create_replica_attestation(
            self.treasury_ledger, "v0", epoch, height, nonce, signer
        )
        self.epoch_store = FakeEpochStore(self.members)
        self.registry = object()
        self.state_db = str(tmp_path / "observer-node.sqlite")
        self.rules_engine = FakeRules()
        self.census = FakeCensus(self.rules_engine)
        self.governance_store = FakeGovernance(self.registry, self.rules_engine, self.census)
        self.decision_ledger = FakeDecisionLedger()
        self.trusted_peers = {"peer": private.public_key()}
        self.consensus_peers = {}
        self.client_ssl_context = object()
        self.server_ssl_context = object()
        self.consensus_engine = None
        self.certificate_store = None
        self.checkpoint_manager = None
        self.bootstrap_required = True
        self.bootstrap_ready = False
        self.bootstrap_stage = "quarantined"
        self._bootstrap_in_progress = False
        self.calls = []
        self.rules_fail = rules_fail

    def _require_bootstrap_ready(self):
        if self.bootstrap_required and not self.bootstrap_ready:
            raise RuntimeError("quarantined")

    async def synchronize_epoch_from_peer(self, *args):
        self.calls.append("validator_epochs")
        return 0

    def attach_consensus_engine(self, engine, height, epoch=None):
        self.calls.append("attach_engine")
        self.consensus_engine = engine
        self.certificate_store = FakeCertificateStore()
        self.checkpoint_manager = SimpleNamespace(
            get_package=lambda epoch, height: {"certificate": {"state_root": "b" * 64}}
        )

    async def synchronize_checkpoint_from_peer(self, *args):
        self.calls.append("checkpoint")
        return True

    async def synchronize_ruleset_history_from_peer(self, *args):
        self.calls.append("ruleset_history")
        if self.rules_fail:
            raise RuntimeError("stale ruleset history")
        self.rules_engine.bootstrap_verified = True

    async def request(self, peer, host, port, message_type, payload):
        if message_type == "governance.sync":
            return {"proposals": [], "offset": 0, "total_count": 0,
                    "state_hash": hashlib.sha256(b"OCW-GOVERNANCE-STATE-V1\\n").hexdigest()}
        if message_type == "consensus.sync.request":
            return {"certificates": []}
        raise AssertionError(message_type)

    def _verified_validator_set_for_epoch(self, epoch):
        return self.epoch_store.validator_set_for_epoch(epoch)


def _make_bootstrap(node):
    return UnifiedNodeBootstrap(
        node, "peer", "127.0.0.1", 9000, 0, 7,
        lambda members: object(),
        expected_genesis_validator_set_hash=validator_set_hash(node.members),
        expected_genesis_ruleset_hash=node.rules_engine.history()[0]["ruleset_hash"],
        multi_source_verifier=FakeMultiSourceVerifier(),
        require_tls=False,
    )


def test_unified_bootstrap_runs_stages_in_order_and_admits_only_at_end(tmp_path, monkeypatch):
    node = FakeNode(tmp_path)
    monkeypatch.setattr(bootstrap_module, "export_snapshot",
                        lambda registry, epoch, height: {"state_root": "b" * 64})
    monkeypatch.setattr(bootstrap_module, "_validate_snapshot_contents", lambda snapshot: None)

    report = asyncio.run(_make_bootstrap(node).run())

    assert report.status == "admitted"
    assert report.multi_source_validator_ids == ["v0"]
    assert report.multi_source_state_commitment == "c" * 64
    assert report.validator_independence["status"] == "independent"
    assert report.completed_stages == [
        "trust_anchor", "validator_epochs", "checkpoint", "registry",
        "ruleset_history", "census", "governance", "finality",
        "multi_source_verification", "treasury_replica_audit", "admitted",
    ]
    assert node.bootstrap_required is True
    assert node.bootstrap_ready is True
    assert node.bootstrap_stage == "admitted"
    assert node.calls == ["validator_epochs", "attach_engine", "checkpoint", "ruleset_history"]


def test_unified_bootstrap_failure_keeps_node_quarantined(tmp_path, monkeypatch):
    node = FakeNode(tmp_path, rules_fail=True)
    monkeypatch.setattr(bootstrap_module, "export_snapshot",
                        lambda registry, epoch, height: {"state_root": "b" * 64})
    monkeypatch.setattr(bootstrap_module, "_validate_snapshot_contents", lambda snapshot: None)

    with pytest.raises(BootstrapError, match="stale ruleset history"):
        asyncio.run(_make_bootstrap(node).run())

    assert node.bootstrap_required is True
    assert node.bootstrap_ready is False
    assert node.bootstrap_stage == "quarantined"



def test_unified_bootstrap_defaults_to_non_validator_observer(tmp_path, monkeypatch):
    node = FakeNode(tmp_path)
    monkeypatch.setattr(bootstrap_module, "export_snapshot",
                        lambda registry, epoch, height: {"state_root": "b" * 64})
    monkeypatch.setattr(bootstrap_module, "_validate_snapshot_contents", lambda snapshot: None)

    bootstrap = UnifiedNodeBootstrap(
        node, "peer", "127.0.0.1", 9000, 0, 7,
        expected_genesis_validator_set_hash=validator_set_hash(node.members),
        expected_genesis_ruleset_hash=node.rules_engine.history()[0]["ruleset_hash"],
        multi_source_verifier=FakeMultiSourceVerifier(),
        require_tls=False,
    )
    report = asyncio.run(bootstrap.run())

    assert report.status == "admitted"
    assert report.node_role == "observer"
    assert node.consensus_engine.is_validator is False



def test_unified_bootstrap_requires_operator_pinned_genesis_ruleset_hash(tmp_path):
    node = FakeNode(tmp_path)
    bootstrap = UnifiedNodeBootstrap(
        node, "peer", "127.0.0.1", 9000, 0, 7,
        expected_genesis_validator_set_hash=validator_set_hash(node.members),
    )
    with pytest.raises(BootstrapError, match="genesis Ruleset hash is mandatory"):
        asyncio.run(bootstrap.run())
    assert node.bootstrap_ready is False
    assert node.bootstrap_stage == "quarantined"
    assert node.calls == []


def test_unified_bootstrap_rejects_missing_multi_source_verifier(tmp_path):
    node = FakeNode(tmp_path)
    bootstrap = UnifiedNodeBootstrap(
        node, "peer", "127.0.0.1", 9000, 0, 7,
        expected_genesis_validator_set_hash=validator_set_hash(node.members),
        expected_genesis_ruleset_hash=node.rules_engine.history()[0]["ruleset_hash"],
        require_tls=False,
    )
    with pytest.raises(BootstrapError, match="MultiSourceStateVerifier is mandatory"):
        asyncio.run(bootstrap.run())
    assert node.bootstrap_ready is False
    assert node.bootstrap_stage == "quarantined"


def test_unified_bootstrap_multi_source_failure_keeps_node_quarantined(tmp_path, monkeypatch):
    class RejectingVerifier(FakeMultiSourceVerifier):
        async def verify(self, **kwargs):
            raise RuntimeError("no matching independent validator quorum")

    node = FakeNode(tmp_path)
    monkeypatch.setattr(bootstrap_module, "export_snapshot",
                        lambda registry, epoch, height: {"state_root": "b" * 64})
    monkeypatch.setattr(bootstrap_module, "_validate_snapshot_contents", lambda snapshot: None)
    bootstrap = UnifiedNodeBootstrap(
        node, "peer", "127.0.0.1", 9000, 0, 7,
        lambda members: object(),
        expected_genesis_validator_set_hash=validator_set_hash(node.members),
        expected_genesis_ruleset_hash=node.rules_engine.history()[0]["ruleset_hash"],
        multi_source_verifier=RejectingVerifier(),
        require_tls=False,
    )
    with pytest.raises(BootstrapError, match="no matching independent"):
        asyncio.run(bootstrap.run())
    assert node.bootstrap_ready is False
    assert node.bootstrap_stage == "quarantined"


def test_treasury_replica_audit_keeps_joining_node_quarantined_without_quorum(tmp_path):
    node = FakeNode(tmp_path)
    node.treasury_replica_attestation_provider = None
    node.attach_consensus_engine(object(), 7, epoch=0)
    bootstrap = _make_bootstrap(node)
    with pytest.raises(BootstrapError, match="insufficient_quorum"):
        asyncio.run(bootstrap._audit_treasury_replicas(node.members))
    assert node.bootstrap_ready is False
    assert node.bootstrap_stage == "quarantined"
