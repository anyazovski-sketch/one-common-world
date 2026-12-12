from collections import deque

import pytest

from ocw_node.bft import BFTError, BFTStateMachine, value_digest
from ocw_node.commit_sync import CommitCertificateStore
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.decision_ledger import ConstitutionalDecisionLedger, DecisionLedgerError
from ocw_node.distributed_one_id import SQLiteRegistry
from ocw_node.governance import GovernanceStore
from ocw_node.one_id import create_one_id
from ocw_node.p2p import P2PNode


def participant(registry):
    controller, _ = generate_keypair()
    guardian, _ = generate_keypair()
    document = create_one_id("human", controller, [("guardian-a", guardian.public_key())], 1)
    registry.register_genesis(document)
    return document, controller


def accepted_decision(registry, database):
    document, key = participant(registry)
    store = GovernanceStore(database, registry, allow_legacy_electorate=True)
    proposal = store.create_proposal(
        document["one_id"], key, "general", "Network decision",
        "A decision to be finalized by BFT.", {"resolution": "approve"}, now=1)
    store.start_voting(proposal["proposal_id"], [document["one_id"]], now=2)
    store.cast_vote(proposal["proposal_id"], document["one_id"], key, "yes", now=3)
    store.close_voting(proposal["proposal_id"], now=4)
    return store, store.get_proposal(proposal["proposal_id"])


def test_decision_is_not_finalized_until_bft_commit_and_certificate(tmp_path):
    keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
    members = ValidatorSet(50, {name: key.public_key() for name, key in keys.items()}, 1)
    source_registry = SQLiteRegistry(tmp_path / "source-registry.sqlite")
    source_store, bundle = accepted_decision(source_registry, tmp_path / "source-governance.sqlite")
    command = ConstitutionalDecisionLedger.command_for(bundle)

    nodes = {}
    ledgers = {}
    stores = {}
    for name, key in keys.items():
        registry = SQLiteRegistry(tmp_path / f"{name}-registry.sqlite")
        registry.register_genesis(source_registry.get_current(bundle["proposal"]["signer_one_id"]))
        governance = GovernanceStore(tmp_path / f"{name}-governance.sqlite", registry, allow_legacy_electorate=True)
        engine = BFTStateMachine(name, key, members, tmp_path / f"{name}-bft.sqlite")
        node = P2PNode(key, {}, registry, tmp_path / f"{name}-p2p.sqlite",
                       consensus_engine=engine, governance_store=governance, allow_legacy_rules=True)
        nodes[name], ledgers[name] = node, node.decision_ledger
        stores[name] = node.certificate_store

    assert all(ledgers[name].get(bundle["proposal"]["proposal_id"]) is None for name in nodes)
    tampered_bundle = dict(bundle)
    tampered_bundle["decision"] = {**bundle["decision"], "yes": 999}
    with pytest.raises(BFTError, match="rejected before PREPARE"):
        nodes["v0"].consensus_engine.propose(
            6, {"operation": "governance.decision", "proposal_bundle": tampered_bundle})
    queue = deque(("v0", message) for message in nodes["v0"].consensus_engine.propose(7, command))
    steps = 0
    while queue:
        sender, message = queue.popleft()
        for recipient, node in nodes.items():
            if recipient != sender:
                outbound = node.consensus_engine.receive(message)
                queue.extend((recipient, item) for item in outbound)
        steps += 1
        assert steps < 1000

    proposal_id = bundle["proposal"]["proposal_id"]
    for name, node in nodes.items():
        finalized = ledgers[name].get(proposal_id)
        assert finalized is not None
        assert finalized["height"] == 7
        assert finalized["command_hash"] == value_digest(command)
        certificate = stores[name].build_local(7)
        assert stores[name].verify(certificate)
        assert certificate["value"] == command

    # A non-validator node can recover the same decision from its neighbor's
    # archived Commit Certificate and independently re-apply the bundle.
    source = nodes["v0"]
    target_registry = SQLiteRegistry(tmp_path / "sync-target-registry.sqlite")
    target_registry.register_genesis(source_registry.get_current(bundle["proposal"]["signer_one_id"]))
    target_governance = GovernanceStore(tmp_path / "sync-target-governance.sqlite", target_registry, allow_legacy_electorate=True)
    target_engine = BFTStateMachine("v3", keys["v3"], members, tmp_path / "sync-target-bft.sqlite")
    target = P2PNode(keys["v3"], {source.node_id: keys["v0"].public_key()},
                     target_registry, tmp_path / "sync-target-p2p.sqlite",
                     consensus_engine=target_engine, governance_store=target_governance, allow_legacy_rules=True)
    source.trusted_peers[target.node_id] = keys["v3"].public_key()
    async def synchronize():
        host, port = await source.start("127.0.0.1", 0)
        try:
            count = await target.synchronize_decision_ledger_from_peer(
                source.node_id, host, port, start_height=7)
            assert count == 1
        finally:
            await source.close()
    import asyncio
    asyncio.run(synchronize())
    assert target.decision_ledger.get(proposal_id) is not None


def test_decision_ledger_rejects_tampered_bundle_before_bft(tmp_path):
    registry = SQLiteRegistry(tmp_path / "registry.sqlite")
    governance, bundle = accepted_decision(registry, tmp_path / "governance.sqlite")
    ledger = ConstitutionalDecisionLedger(tmp_path / "ledger.sqlite", governance)
    command = ledger.command_for(bundle)
    tampered_bundle = dict(bundle)
    tampered_bundle["decision"] = {**bundle["decision"], "yes": 999}
    tampered = {**command, "proposal_bundle": tampered_bundle}
    with pytest.raises(DecisionLedgerError, match="independent verification"):
        ledger.verify_command(tampered)


def test_decision_ledger_is_idempotent_but_rejects_proposal_replay_at_new_height(tmp_path):
    registry = SQLiteRegistry(tmp_path / "registry.sqlite")
    governance, bundle = accepted_decision(registry, tmp_path / "governance.sqlite")
    ledger = ConstitutionalDecisionLedger(tmp_path / "ledger.sqlite", governance)
    command = ledger.command_for(bundle)
    digest = value_digest(command)
    assert ledger.apply_consensus_command(2, 9, command, digest) is True
    assert ledger.apply_consensus_command(2, 9, command, digest) is False
    with pytest.raises(DecisionLedgerError, match="conflicting BFT-finalized"):
        ledger.apply_consensus_command(2, 10, command, digest)


def test_commit_certificate_sync_applies_finalized_governance_decision(tmp_path):
    registry = SQLiteRegistry(tmp_path / "registry.sqlite")
    governance, bundle = accepted_decision(registry, tmp_path / "governance.sqlite")
    ledger = ConstitutionalDecisionLedger(tmp_path / "ledger.sqlite", governance)
    keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
    members = ValidatorSet(51, {name: key.public_key() for name, key in keys.items()}, 1)
    engines = {name: BFTStateMachine(name, key, members, tmp_path / f"{name}.bft.sqlite")
               for name, key in keys.items()}
    command = ledger.command_for(bundle)
    queue = deque(("v0", msg) for msg in engines["v0"].propose(0, command))
    while queue:
        sender, message = queue.popleft()
        for recipient, engine in engines.items():
            if recipient != sender:
                queue.extend((recipient, out) for out in engine.receive(message))
    source_store = CommitCertificateStore(tmp_path / "source-certs.sqlite", engines["v0"])
    certificate = source_store.build_local(0)
    target_registry = SQLiteRegistry(tmp_path / "target-registry.sqlite")
    target_registry.register_genesis(registry.get_current(bundle["proposal"]["signer_one_id"]))
    target_governance = GovernanceStore(tmp_path / "target-governance.sqlite", target_registry, allow_legacy_electorate=True)
    target_ledger = ConstitutionalDecisionLedger(tmp_path / "target-ledger.sqlite", target_governance)
    target_engine = BFTStateMachine("v3", keys["v3"], members, tmp_path / "target-engine.sqlite")
    target_store = CommitCertificateStore(
        tmp_path / "target-certs.sqlite", target_engine, target_registry,
        command_handler=target_ledger.apply_consensus_command)
    assert target_store.import_and_apply(certificate) is True
    assert target_ledger.get(bundle["proposal"]["proposal_id"])["decision_hash"]
