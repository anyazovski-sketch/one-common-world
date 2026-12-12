import json
import sqlite3

import pytest

from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.multi_source_verification import DOMAIN, state_commitment
from ocw_node.validator_attestation import (
    ValidatorAttestationError, ValidatorStateAttestationService,
)


class FakeCheckpointManager:
    def __init__(self, database, certificate, snapshot):
        self.database = str(database)
        self.certificate = certificate
        self.snapshot = snapshot
        with sqlite3.connect(self.database) as db:
            db.execute("CREATE TABLE checkpoint_certificates(epoch INTEGER,height INTEGER,state_root TEXT,certificate_json BLOB,PRIMARY KEY(epoch,height))")
            db.execute("INSERT INTO checkpoint_certificates VALUES(0,7,?,?)",
                       (snapshot["state_root"], json.dumps(certificate)))

    def verify_certificate(self, certificate):
        assert certificate == self.certificate
        return True

    def get_package(self, epoch, height):
        assert (epoch, height) == (0, 7)
        return {"certificate": self.certificate, "snapshot": self.snapshot}


class FakeRules:
    active_hash = "a" * 64

    def history(self):
        return [{"revision": 1, "ruleset_hash": self.active_hash}]

    def hash_at(self, epoch, height):
        return self.active_hash

    def verify_checkpoint_ruleset(self, epoch, height, digest):
        assert digest == self.active_hash
        return True


class FakeEpochStore:
    def __init__(self, members):
        self.genesis_set = members

    def export_anchored_chain(self):
        return []

    def validator_set_for_epoch(self, epoch):
        assert epoch == 0
        return self.genesis_set


class FakeCensus:
    def __init__(self, database, rules, checkpoint):
        self.database = str(database)
        self.rules_engine = rules
        self.checkpoint_manager = checkpoint
        with sqlite3.connect(self.database) as db:
            db.execute("""CREATE TABLE census_certificates(
                census_id TEXT PRIMARY KEY,epoch INTEGER,height INTEGER,census_root TEXT,
                certificate_json BLOB,entries_json BLOB)""")

    def entries_for(self, census_id):
        raise AssertionError("empty census store has no roster")


class FakeGovernance:
    def __init__(self, registry, rules, census):
        self.registry = registry
        self.rules_engine = rules
        self.census_manager = census

    def state_hash(self):
        return "b" * 64


def make_service(tmp_path, monkeypatch):
    pairs = [generate_keypair() for _ in range(4)]
    members = ValidatorSet(0, {f"v{i}": pair[0].public_key()
                               for i, pair in enumerate(pairs)}, 1)
    certificate = {"epoch": 0, "height": 7, "state_root": "c" * 64,
                   "checkpoint": "certified"}
    snapshot = {"epoch": 0, "height": 7, "state_root": "c" * 64}
    checkpoint = FakeCheckpointManager(tmp_path / "checkpoint.sqlite", certificate, snapshot)
    rules = FakeRules()
    registry = object()
    census = FakeCensus(tmp_path / "census.sqlite", rules, checkpoint)
    governance = FakeGovernance(registry, rules, census)
    epoch_store = FakeEpochStore(members)

    import ocw_node.validator_attestation as module
    monkeypatch.setattr(module, "_validate_snapshot_contents", lambda value: True)
    monkeypatch.setattr(module, "export_snapshot", lambda registry, epoch, height: snapshot)

    service = ValidatorStateAttestationService(
        tmp_path / "attestations.sqlite", private_key=pairs[0][0], validator_id="v0",
        checkpoint_manager=checkpoint, registry=registry, rules_engine=rules,
        epoch_store=epoch_store, census_manager=census, governance_store=governance,
    )
    return service, pairs[0][0], checkpoint


def test_service_derives_and_signs_all_six_commitments(tmp_path, monkeypatch):
    service, private_key, _ = make_service(tmp_path, monkeypatch)
    attestation = service.attest(0, 7)

    assert attestation["validator_id"] == "v0"
    assert attestation["epoch"] == 0
    assert attestation["height"] == 7
    assert set(attestation) == {
        "protocol", "protocol_version", "validator_id", "epoch", "height",
        "checkpoint_certificate_hash", "registry_state_root",
        "ruleset_history_head", "validator_history_head", "census_state_hash",
        "governance_state_hash", "signature",
    }
    unsigned = {key: value for key, value in attestation.items() if key != "signature"}
    import base64
    signature = base64.urlsafe_b64decode(attestation["signature"] + "==")
    private_key.public_key().verify(signature, DOMAIN + __import__("rfc8785").dumps(unsigned))
    assert attestation["checkpoint_certificate_hash"] == state_commitment({"epoch": 0, "height": 7, "state_root": "c" * 64,
                       "checkpoint": "certified"})


def test_service_persists_checkpoint_signing_lock(tmp_path, monkeypatch):
    service, _, _ = make_service(tmp_path, monkeypatch)
    first = service.attest(0, 7)
    assert service.attest(0, 7) == first

    with sqlite3.connect(service.database) as db:
        db.execute("UPDATE validator_attestations SET statement_hash=? WHERE epoch=0 AND height=7",
                   ("f" * 64,))
    with pytest.raises(ValidatorAttestationError, match="anti-equivocation"):
        service.attest(0, 7)


def test_service_rejects_missing_shared_store_configuration(tmp_path):
    with pytest.raises(ValidatorAttestationError, match="all verified OCW state stores"):
        ValidatorStateAttestationService(
            tmp_path / "bad.sqlite", private_key=generate_keypair()[0], validator_id="v0",
            checkpoint_manager=object(), registry=object(), rules_engine=None,
            epoch_store=None, census_manager=None, governance_store=None,
        )


def test_service_discovers_latest_certified_checkpoint(tmp_path, monkeypatch):
    service, _, _ = make_service(tmp_path, monkeypatch)
    assert service.latest_checkpoint(0) == 7
    assert service.latest_checkpoint(1) is None
