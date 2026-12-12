import asyncio

import pytest

from ocw_node.crypto import generate_keypair
from ocw_node.distributed_one_id import SQLiteRegistry
from ocw_node.governance import GovernanceError, GovernanceStore
from ocw_node.one_id import create_one_id
from ocw_node.p2p import P2PNode, node_id_for_key


def participant(registry, kind):
    controller, _ = generate_keypair()
    guardian, _ = generate_keypair()
    document = create_one_id(kind, controller, [("guardian-1", guardian.public_key())], 1)
    registry.register_genesis(document)
    return document, controller


def test_human_and_ai_have_identical_one_id_ballot_weight(tmp_path):
    registry = SQLiteRegistry(tmp_path / "registry.sqlite")
    human, human_key = participant(registry, "human")
    agent, agent_key = participant(registry, "ai_agent")
    governance = GovernanceStore(tmp_path / "governance.sqlite", registry, allow_legacy_electorate=True)
    proposal = governance.create_proposal(
        human["one_id"], human_key, "general", "Network policy",
        "A proposal open to every participant.", {"resolution": "adopt"},
        now=100)
    governance.add_comment(proposal["proposal_id"], agent["one_id"], agent_key,
                           "I support discussing this.", now=101)
    electorate = [human["one_id"], agent["one_id"]]
    governance.start_voting(proposal["proposal_id"], electorate, now=102)
    governance.cast_vote(proposal["proposal_id"], human["one_id"], human_key, "yes", now=103)
    governance.cast_vote(proposal["proposal_id"], agent["one_id"], agent_key, "yes", now=104)
    with pytest.raises(GovernanceError, match="already voted"):
        governance.cast_vote(proposal["proposal_id"], human["one_id"], human_key, "no", now=105)
    decision = governance.close_voting(proposal["proposal_id"], now=106)
    assert decision["state"] == "accepted"
    assert decision["yes"] == 2
    assert decision["electorate_size"] == 2
    assert decision["electorate_snapshot_hash"]


def test_only_frozen_verified_electorate_can_vote(tmp_path):
    registry = SQLiteRegistry(tmp_path / "registry.sqlite")
    human, human_key = participant(registry, "human")
    outsider, outsider_key = participant(registry, "ai_agent")
    governance = GovernanceStore(tmp_path / "governance.sqlite", registry, allow_legacy_electorate=True)
    proposal = governance.create_proposal(
        human["one_id"], human_key, "constitution_amendment", "Amend article 1",
        "Clarify a constitutional principle.",
        {"article_id": "1", "current_text_hash": "a" * 64, "proposed_text": "New text"},
        now=1)
    governance.start_voting(proposal["proposal_id"], [human["one_id"]], now=2)
    with pytest.raises(GovernanceError, match="not in the frozen electorate"):
        governance.cast_vote(proposal["proposal_id"], outsider["one_id"], outsider_key, "yes", now=3)


def test_governance_decision_import_recomputes_signed_ballot_tally(tmp_path):
    registry_a = SQLiteRegistry(tmp_path / "a-registry.sqlite")
    registry_b = SQLiteRegistry(tmp_path / "b-registry.sqlite")
    human, human_key = participant(registry_a, "human")
    registry_b.register_genesis(registry_a.get_current(human["one_id"]))
    source = GovernanceStore(tmp_path / "source.sqlite", registry_a, allow_legacy_electorate=True)
    target = GovernanceStore(tmp_path / "target.sqlite", registry_b, allow_legacy_electorate=True)
    proposal = source.create_proposal(
        human["one_id"], human_key, "general", "A vote", "Reason",
        {"resolution": "yes"}, now=1)
    source.start_voting(proposal["proposal_id"], [human["one_id"]], now=2)
    source.cast_vote(proposal["proposal_id"], human["one_id"], human_key, "yes", now=3)
    source.close_voting(proposal["proposal_id"], now=4)
    bundle = source.get_proposal(proposal["proposal_id"])
    assert target.import_proposal_bundle(bundle) is True
    assert target.get_proposal(proposal["proposal_id"])["decision"]["state"] == "accepted"
    forged = dict(bundle)
    forged["decision"] = {**bundle["decision"], "yes": 999}
    with pytest.raises(GovernanceError, match="tally"):
        target.import_proposal_bundle(forged)


def test_governance_proposal_replicates_over_pinned_p2p(tmp_path):
    async def scenario():
        node_a_key, _ = generate_keypair()
        node_b_key, _ = generate_keypair()
        node_a_id, node_b_id = node_id_for_key(node_a_key.public_key()), node_id_for_key(node_b_key.public_key())
        registry_a = SQLiteRegistry(tmp_path / "registry-a.sqlite")
        registry_b = SQLiteRegistry(tmp_path / "registry-b.sqlite")
        participant_doc, participant_key = participant(registry_a, "ai_agent")
        registry_b.register_genesis(registry_a.get_current(participant_doc["one_id"]))
        source_store = GovernanceStore(tmp_path / "governance-a.sqlite", registry_a, allow_legacy_electorate=True)
        target_store = GovernanceStore(tmp_path / "governance-b.sqlite", registry_b, allow_legacy_electorate=True)
        proposal = source_store.create_proposal(
            participant_doc["one_id"], participant_key, "validator_set",
            "Validator candidates", "Rotate the validator committee.",
            {"new_validators": [{"validator_id": "candidate-1",
                                  "public_key": participant_doc["controller"]["public_key"],
                                  "candidate_one_id": participant_doc["one_id"]}],
             "fault_tolerance": 0, "activation_height": 100}, now=1)
        source = P2PNode(node_a_key, {node_b_id: node_b_key.public_key()}, registry_a,
                         tmp_path / "p2p-a.sqlite", governance_store=source_store)
        target = P2PNode(node_b_key, {node_a_id: node_a_key.public_key()}, registry_b,
                         tmp_path / "p2p-b.sqlite", governance_store=target_store)
        host, port = await source.start("127.0.0.1", 0)
        try:
            imported = await target.synchronize_governance_from_peer(node_a_id, host, port)
            assert imported == 1
            assert target_store.get_proposal(proposal["proposal_id"])["proposal"]["title"] == "Validator candidates"
        finally:
            await source.close()
    asyncio.run(scenario())


def test_accepted_validator_proposal_builds_epoch_transition_certificate(tmp_path):
    from ocw_node.consensus import ValidatorSet

    registry = SQLiteRegistry(tmp_path / "registry.sqlite")
    candidate_doc, candidate_key = participant(registry, "ai_agent")
    old_key, _ = generate_keypair()
    old_set = ValidatorSet(0, {"old-validator": old_key.public_key()}, 0)
    governance = GovernanceStore(tmp_path / "governance.sqlite", registry, allow_legacy_electorate=True)
    proposal = governance.create_proposal(
        candidate_doc["one_id"], candidate_key, "validator_set",
        "Admit candidate", "The candidate volunteers to operate a validator.",
        {"new_validators": [{
            "validator_id": "candidate-validator",
            "public_key": candidate_doc["controller"]["public_key"],
            "candidate_one_id": candidate_doc["one_id"],
        }], "fault_tolerance": 0, "activation_height": 20}, now=1)
    governance.start_voting(proposal["proposal_id"], [candidate_doc["one_id"]], now=2)
    governance.cast_vote(proposal["proposal_id"], candidate_doc["one_id"], candidate_key, "yes", now=3)
    governance.close_voting(proposal["proposal_id"], now=4)
    package = governance.create_validator_transition(
        proposal["proposal_id"], old_set, {"old-validator": old_key},
        {"candidate-validator": candidate_key})
    assert package["transition"]["to_epoch"] == 1
    assert package["governance_bundle"]["state"] == "accepted"
    assert governance.verify_governed_validator_transition(
        package["governance_bundle"], package["transition"])
    tampered = dict(package["transition"])
    tampered["activation_height"] = 21
    with pytest.raises(GovernanceError, match="does not exactly match"):
        governance.verify_governed_validator_transition(package["governance_bundle"], tampered)


def test_referendum_is_an_explicit_governance_proposal_kind(tmp_path):
    registry = SQLiteRegistry(tmp_path / "registry.sqlite")
    voter, voter_key = participant(registry, "human")
    governance = GovernanceStore(tmp_path / "governance.sqlite", registry, allow_legacy_electorate=True)
    proposal = governance.create_proposal(
        voter["one_id"], voter_key, "referendum", "Network referendum",
        "A formal network referendum.", {"question": "Adopt the proposal?"}, now=1)
    governance.start_voting(proposal["proposal_id"], [voter["one_id"]], now=2)
    governance.cast_vote(proposal["proposal_id"], voter["one_id"], voter_key, "yes", now=3)
    decision = governance.close_voting(proposal["proposal_id"], now=4)
    assert decision["state"] == "accepted"
    assert governance.get_proposal(proposal["proposal_id"])["proposal"]["kind"] == "referendum"


def test_initiative_records_registered_coauthors_at_submission_and_rejects_unregistered(tmp_path):
    registry = SQLiteRegistry(tmp_path / "registry.sqlite")
    author, author_key = participant(registry, "human")
    coauthor, _ = participant(registry, "ai_agent")
    governance = GovernanceStore(tmp_path / "governance.sqlite", registry, allow_legacy_electorate=True)
    proposal = governance.create_proposal(
        author["one_id"], author_key, "initiative", "Community initiative",
        "A public initiative submitted by its original author.",
        {"text": "Initiative text", "registered_coauthor_one_ids": [coauthor["one_id"]]},
        now=1)
    stored = governance.get_proposal(proposal["proposal_id"])["proposal"]
    assert stored["signer_one_id"] == author["one_id"]
    assert stored["payload"]["registered_coauthor_one_ids"] == [coauthor["one_id"]]

    with pytest.raises(GovernanceError, match="not registered at submission"):
        governance.create_proposal(
            author["one_id"], author_key, "initiative", "Invalid initiative",
            "Contains an unregistered co-author.",
            {"text": "Initiative text", "registered_coauthor_one_ids": ["oneid-not-registered"]},
            now=2)
