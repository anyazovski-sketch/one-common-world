import asyncio
from collections import deque

from ocw_node.bft import BFTObserverContext, BFTStateMachine
from ocw_node.commit_sync import CommitCertificateStore, async_sync_from_peer
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.distributed_one_id import SQLiteRegistry
from ocw_node.one_id import create_one_id
from ocw_node.p2p import P2PNode, node_id_for_key


def _commit_from_partitioned_quorum(engines, command, height, active_ids):
    queue = deque((engines[active_ids[0]].validator_id, message)
                  for message in engines[active_ids[0]].propose(height, command))
    steps = 0
    while queue:
        sender, message = queue.popleft()
        for validator_id in active_ids:
            if validator_id == sender:
                continue
            for outgoing in engines[validator_id].receive(message):
                queue.append((validator_id, outgoing))
        steps += 1
        assert steps < 500
    assert engines[active_ids[0]]._state(height)["committed_hash"] is not None


def test_partitioned_validator_rejoins_and_recovers_after_process_restart(tmp_path):
    async def scenario():
        keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
        members = ValidatorSet(41, {name: key.public_key() for name, key in keys.items()}, 1)
        engines = {
            name: BFTStateMachine(name, key, members, tmp_path / f"{name}-bft.sqlite")
            for name, key in keys.items()
        }
        source_id = node_id_for_key(keys["v0"].public_key())
        target_id = node_id_for_key(keys["v3"].public_key())
        source_registry = SQLiteRegistry(tmp_path / "source-registry.sqlite")
        source = P2PNode(
            keys["v0"], {target_id: keys["v3"].public_key()}, source_registry,
            tmp_path / "source-p2p.sqlite", consensus_engine=engines["v0"])
        target_registry = SQLiteRegistry(tmp_path / "target-registry.sqlite")
        target = P2PNode(
            keys["v3"], {source_id: keys["v0"].public_key()}, target_registry,
            tmp_path / "target-p2p.sqlite", consensus_engine=engines["v3"])

        participant, _ = generate_keypair()
        guardian, _ = generate_keypair()
        document = create_one_id(
            "human", participant, [("guardian-a", guardian.public_key())], 1)
        command = {"operation": "identity.genesis", "document": document}

        # v3 is partitioned away. The remaining three validators form a quorum.
        _commit_from_partitioned_quorum(engines, command, 0, ["v0", "v1", "v2"])
        assert engines["v3"]._state(0)["committed_hash"] is None
        assert source_registry.get_current(document["one_id"]) == document
        assert target_registry.get_current(document["one_id"]) is None

        host, port = await source.start("127.0.0.1", 0)
        try:
            from ocw_node.commit_sync import async_sync_from_peer
            imported = await async_sync_from_peer(
                target.certificate_store, target, source_id, host, port,
                start_height=0, limit=10)
            assert imported == 1
            assert target_registry.get_current(document["one_id"]) == document
            assert engines["v3"]._state(0)["committed_hash"] == engines["v0"]._state(0)["committed_hash"]
        finally:
            await source.close()

        # Re-open both durable stores through a fresh node instance. Startup
        # replay closes the crash window between certificate persistence and
        # application-state persistence.
        restarted_engine = BFTStateMachine(
            "v3", keys["v3"], members, tmp_path / "v3-bft.sqlite")
        restarted_registry = SQLiteRegistry(tmp_path / "target-registry.sqlite")
        restarted = P2PNode(
            keys["v3"], {source_id: keys["v0"].public_key()}, restarted_registry,
            tmp_path / "target-p2p.sqlite", consensus_engine=restarted_engine)
        assert restarted_registry.get_current(document["one_id"]) == document
        assert restarted.certificate_store.next_missing_height() == 1
        await restarted.close()
        await target.close()

    asyncio.run(scenario())

def test_restart_replays_every_certified_governance_command_kind_idempotently(tmp_path):
    keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
    members = ValidatorSet(42, {name: key.public_key() for name, key in keys.items()}, 1)
    engines = {
        name: BFTStateMachine(name, key, members, tmp_path / f"source-{name}.sqlite")
        for name, key in keys.items()
    }
    operations = [
        "governance.proposal.submit",
        "governance.ballot.submit",
        "governance.lifecycle.transition",
        "governance.decision",
        "governance.ruleset.activate",
        "treasury.ledger_event",
    ]
    certificates = []
    source_store = CommitCertificateStore(tmp_path / "source-certificates.sqlite", engines["v0"])
    for height, operation in enumerate(operations):
        command = {"operation": operation, "test_payload": {"height": height}}
        _commit_from_partitioned_quorum(engines, command, height, ["v0", "v1", "v2", "v3"])
        certificate = source_store.build_local(height)
        source_store.store(certificate)
        certificates.append(certificate)

    observer = BFTObserverContext(members, tmp_path / "observer-bft.sqlite")
    registry = SQLiteRegistry(tmp_path / "observer-registry.sqlite")
    applied = set()

    def apply_governance(epoch, height, value, digest):
        key = (epoch, height, digest)
        if key in applied:
            return False
        applied.add(key)
        return True

    recovery = CommitCertificateStore(
        tmp_path / "observer-certificates.sqlite", observer, registry,
        command_handler=apply_governance)
    for certificate in certificates:
        assert recovery.store(certificate) is True

    assert recovery.recover_after_restart() == len(operations)
    assert [item[1] for item in sorted(applied, key=lambda item: item[1])] == list(range(len(operations)))
    assert recovery.recover_after_restart() == 0
    assert recovery.next_missing_height() == len(operations)


def test_two_two_partition_cannot_finalize_governance_command_without_quorum(tmp_path):
    keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
    members = ValidatorSet(43, {name: key.public_key() for name, key in keys.items()}, 1)
    engines = {
        name: BFTStateMachine(name, key, members, tmp_path / f"split-{name}.sqlite")
        for name, key in keys.items()
    }
    command = {
        "operation": "governance.proposal.submit",
        "proposal": {"proposal_id": "unfinalized-on-minority"},
    }
    queue = deque(("v0", message) for message in engines["v0"].propose(0, command))
    steps = 0
    while queue:
        sender, message = queue.popleft()
        for recipient in ("v0", "v1"):
            if recipient != sender:
                for outgoing in engines[recipient].receive(message):
                    queue.append((recipient, outgoing))
        steps += 1
        assert steps < 100
    assert engines["v0"]._state(0)["committed_hash"] is None
    assert engines["v1"]._state(0)["committed_hash"] is None
    assert engines["v2"]._state(0)["committed_hash"] is None
    assert engines["v3"]._state(0)["committed_hash"] is None
