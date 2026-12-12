import base64
import pytest
import rfc8785

from ocw_node.crypto import generate_keypair
from ocw_node.distributed_one_id import SQLiteRegistry
from ocw_node.governance import ACTION_DOMAIN, GovernanceError, GovernanceStore
from ocw_node.constitutional_census import census_root
from ocw_node.one_id import create_one_id


class FakeCertifiedCensus:
    """Governance integration fixture; cryptographic certificate tests live in CIC tests."""
    def __init__(self, entries):
        self.entries = entries
        self.certificate = {
            "statement": {
                "protocol": "ocw-constitutional-census",
                "protocol_version": "0.1.0",
                "census_id": "census-test-001",
                "epoch": 3,
                "height": 42,
                "state_root": "1" * 64,
                "validator_set_hash": "2" * 64,
                "ruleset_hash": "3" * 64,
                "entry_count": len(entries),
                "census_root": census_root(entries),
            },
            "votes": [{"validator_id": "fixture"}],
        }
        self.checkpoint = {"epoch": 3, "height": 42, "state_root": "1" * 64}

    def verify_certificate(self, certificate, checkpoint):
        assert certificate == self.certificate
        assert checkpoint == self.checkpoint
        return True

    def entries_for(self, census_id):
        assert census_id == self.certificate["statement"]["census_id"]
        return self.entries

    def proof_for(self, census_id, one_id):
        assert census_id == self.certificate["statement"]["census_id"]
        index = next(i for i, item in enumerate(self.entries) if item["one_id"] == one_id)
        return {"entry": self.entries[index], "proof": {"index": index, "count": len(self.entries), "siblings": []}}

    def verify_member(self, entry, proof, certificate, checkpoint):
        self.verify_certificate(certificate, checkpoint)
        assert proof["count"] == len(self.entries)
        assert self.entries[proof["index"]] == entry
        return True

    def store(self, certificate, entries, checkpoint):
        self.verify_certificate(certificate, checkpoint)
        assert entries == self.entries
        return True


def participant(registry, kind):
    controller, _ = generate_keypair()
    guardian, _ = generate_keypair()
    document = create_one_id(kind, controller, [("guardian", guardian.public_key())], 1)
    registry.register_genesis(document)
    return document, controller


def test_census_is_mandatory_when_configured_and_human_ai_vote_equally(tmp_path):
    registry = SQLiteRegistry(tmp_path / "registry.sqlite")
    human, human_key = participant(registry, "human")
    agent, agent_key = participant(registry, "ai_agent")
    entries = [
        {"one_id": human["one_id"], "revision": 1, "document_hash": "a" * 64, "eligibility": "eligible"},
        {"one_id": agent["one_id"], "revision": 1, "document_hash": "b" * 64, "eligibility": "eligible"},
    ]
    entries.sort(key=lambda x: x["one_id"])
    census = FakeCertifiedCensus(entries)
    governance = GovernanceStore(tmp_path / "governance.sqlite", registry, census_manager=census, allow_legacy_rules=True)
    proposal = governance.create_proposal(
        human["one_id"], human_key, "general", "Equal vote", "One ONE ID, one vote.",
        {"resolution": "adopt"}, now=1)

    with pytest.raises(GovernanceError, match="quorum-certified Constitutional Identity Census is required"):
        governance.start_voting(proposal["proposal_id"], [human["one_id"], agent["one_id"]], now=2)

    governance.start_voting(
        proposal["proposal_id"], now=2,
        census_certificate=census.certificate,
        checkpoint_certificate=census.checkpoint,
    )
    governance.cast_vote(proposal["proposal_id"], human["one_id"], human_key, "yes", now=3)
    governance.cast_vote(proposal["proposal_id"], agent["one_id"], agent_key, "yes", now=4)
    decision = governance.close_voting(proposal["proposal_id"], now=5)
    assert decision["yes"] == 2
    assert decision["electorate_size"] == 2
    assert decision["census_id"] == "census-test-001"
    assert decision["electorate_snapshot_hash"] == census_root(entries)


def test_census_governance_bundle_rejects_missing_or_tampered_membership_proof(tmp_path):
    registry = SQLiteRegistry(tmp_path / "registry.sqlite")
    human, human_key = participant(registry, "human")
    entries = [{"one_id": human["one_id"], "revision": 1,
                "document_hash": "a" * 64, "eligibility": "eligible"}]
    census = FakeCertifiedCensus(entries)
    governance = GovernanceStore(tmp_path / "governance.sqlite", registry, census_manager=census, allow_legacy_rules=True)
    proposal = governance.create_proposal(
        human["one_id"], human_key, "general", "Census proof", "Proof-bound ballot.",
        {"resolution": "adopt"}, now=1)
    governance.start_voting(proposal["proposal_id"], now=2,
                            census_certificate=census.certificate,
                            checkpoint_certificate=census.checkpoint)
    governance.cast_vote(proposal["proposal_id"], human["one_id"], human_key, "yes", now=3)
    governance.close_voting(proposal["proposal_id"], now=4)
    bundle = governance.get_proposal(proposal["proposal_id"])
    assert bundle["census"]["census_id"] == "census-test-001"

    target_registry = SQLiteRegistry(tmp_path / "target-registry.sqlite")
    target_registry.register_genesis(human)
    target_census = FakeCertifiedCensus(entries)
    target = GovernanceStore(tmp_path / "target.sqlite", target_registry, census_manager=target_census, allow_legacy_rules=True)
    tampered = dict(bundle)
    changed_ballot = dict(bundle["ballots"][0], census_proof={
        "entry": entries[0], "proof": {"index": 0, "count": 99, "siblings": []}})
    unsigned = dict(changed_ballot)
    unsigned.pop("signature")
    changed_ballot["signature"] = base64.urlsafe_b64encode(
        human_key.sign(ACTION_DOMAIN + rfc8785.dumps(unsigned))
    ).rstrip(b"=").decode("ascii")
    tampered["ballots"] = [changed_ballot]
    with pytest.raises(GovernanceError, match="census membership proof"):
        target.import_proposal_bundle(tampered)
