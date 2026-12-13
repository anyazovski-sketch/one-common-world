import asyncio
from collections import deque

from ocw_node.bft import BFTObserverContext, BFTStateMachine
from ocw_node.commit_sync import CommitCertificateStore, async_sync_from_peer
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.distributed_one_id import SQLiteRegistry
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


def test_partitioned_validator_rejoins_by_fetching_only_bft_certified_governance_command(tmp_path):
    async def scenario():
        keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
        members = ValidatorSet(41, {name: key.public_key() for name, key in keys.items()}, 1)
        engines = {
            name: BFTStateMachine(name, key, members, tmp_path / f"{name}-bft.sqlite")
            for name, key in keys.items()
        }
        source_id = node_id_for_key(keys["v0"].public_key())
        target_id = node_id_for_key(keys["v3"].public_key())
        source = P2PNode(
            keys["v0"], {target_id: keys["v3"].public_key()},
            SQLiteRegistry(tmp_path / "source-registry.sqlite"),
            tmp_path / "source-p2p.sqlite", consensus_engine=engines["v0"])
        target_registry = SQLiteRegistry(tmp_path / "target-registry.sqlite")
        target = P2PNode(
            keys["v3"], {source_id: keys["v0"].public_key()}, target_registry,
            tmp_path / "target-p2p.sqlite", consensus_engine=engines["v3"])

        # Keep v3 disconnected. The remaining three validators are exactly the
        # quorum for f=1 and can finalize; the isolated node cannot.
        command = {
            "operation": "governance.proposal.submit",
            "proposal": {"proposal_id": "partition-rejoin-proposal", "signed": True},
        }
        _commit_from_partitioned_quorum(engines, command, 0, ["v0", "v1", "v2"])
        assert engines["v3"]._state(0)["committed_hash"] is None
        certificate = source.certificate_store.build_local(0)
        source.certificate_store.store(certificate)

        applied = set()
        def apply_governance(epoch, height, value, digest):
            key = (epoch, height, digest)
            if key in applied:
                return False
            applied.add(key)
            assert value == command
            return True

        target.certificate_store.command_handler = apply_governance
        host, port = await source.start("127.0.0.1", 0)
        try:
            imported = await async_sync_from_peer(
                target.certificate_store, target, source_id, host, port,
                start_height=0, limit=10)
            assert imported == 1
            assert engines["v3"]._state(0)["committed_hash"] == certificate["value_hash"]
            assert applied == {(members.epoch, 0, certificate["value_hash"])}
            assert target.certificate_store.next_missing_height() == 1
        finally:
            await source.close()

        # Simulate a process restart after certificate import. The durable
        # archive and BFT log survive; replay is safe and the application handler
        # recognizes the already-applied command.
        restarted_engine = BFTStateMachine(
            "v3", keys["v3"], members, tmp_path / "v3-bft.sqlite")
        restarted_registry = SQLiteRegistry(tmp_path / "target-registry.sqlite")
        replay_store = CommitCertificateStore(
            tmp_path / "target-p2p.sqlite.certificates.sqlite3",
            restarted_engine, restarted_registry, command_handler=apply_governance)
        assert replay_store.recover_after_restart() == 0
        assert restarted_engine._state(0)["committed_hash"] == certificate["value_hash"]
        assert replay_store.next_missing_height() == 1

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
