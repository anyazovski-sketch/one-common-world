import asyncio
from collections import deque

import pytest

from ocw_node.bft import BFTStateMachine
from ocw_node.commit_sync import CommitCertificateError, CommitCertificateStore
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.distributed_one_id import SQLiteRegistry
from ocw_node.one_id import create_one_id
from ocw_node.p2p import P2PNode, node_id_for_key


def test_commit_certificate_is_durable_and_rejects_tampering(tmp_path):
    keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
    members = ValidatorSet(3, {name: key.public_key() for name, key in keys.items()}, 1)
    nodes = {name: BFTStateMachine(name, key, members, tmp_path / f"{name}.db")
             for name, key in keys.items()}
    value = {"operation": "identity.genesis", "document": {"example": True}}
    queue = deque(("v0", msg) for msg in nodes["v0"].propose(0, value))
    while queue:
        sender, message = queue.popleft()
        for recipient, node in nodes.items():
            if recipient != sender:
                queue.extend((recipient, out) for out in node.receive(message))
    store = CommitCertificateStore(tmp_path / "certs.db", nodes["v0"])
    certificate = store.build_local(0)
    assert store.store(certificate) is True
    assert store.store(certificate) is False
    tampered = dict(certificate)
    tampered["value"] = {"operation": "identity.genesis", "document": {"example": False}}
    with pytest.raises(CommitCertificateError, match="hash mismatch"):
        store.verify(tampered)
    restarted = CommitCertificateStore(tmp_path / "certs.db", nodes["v0"])
    assert restarted.export_range(0, 10)[0]["value_hash"] == certificate["value_hash"]


def test_p2p_anti_entropy_recovers_missing_one_id_genesis(tmp_path):
    async def scenario():
        keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
        members = ValidatorSet(17, {name: key.public_key() for name, key in keys.items()}, 1)
        source_registry = SQLiteRegistry(tmp_path / "source-registry.db")
        source_engine = BFTStateMachine("v0", keys["v0"], members, tmp_path / "source-bft.db")
        peer_id = node_id_for_key(keys["v3"].public_key())
        source = P2PNode(keys["v0"], {peer_id: keys["v3"].public_key()},
                         source_registry, tmp_path / "source-p2p.db",
                         consensus_engine=source_engine)

        participant, _ = generate_keypair()
        guardian, _ = generate_keypair()
        document = create_one_id("human", participant, [("guardian-a", guardian.public_key())], 1)
        command = {"operation": "identity.genesis", "document": document}
        replicas = {"v0": source_engine}
        for name in ("v1", "v2"):
            replicas[name] = BFTStateMachine(name, keys[name], members, tmp_path / f"{name}.db")
        queue = deque(("v0", msg) for msg in source_engine.propose(0, command))
        while queue:
            sender, message = queue.popleft()
            for recipient, engine in replicas.items():
                if recipient != sender:
                    queue.extend((recipient, out) for out in engine.receive(message))

        target_registry = SQLiteRegistry(tmp_path / "target-registry.db")
        target_engine = BFTStateMachine("v3", keys["v3"], members, tmp_path / "target-bft.db")
        target = P2PNode(keys["v3"], {source.node_id: keys["v0"].public_key()},
                         target_registry, tmp_path / "target-p2p.db",
                         consensus_engine=target_engine)
        host, port = await source.start("127.0.0.1", 0)
        try:
            applied = await target.synchronize_from_peer(source.node_id, host, port)
            assert applied == 1
            assert target_registry.get_current(document["one_id"]) == document
            assert target_engine._state(0)["committed_hash"] == source_engine._state(0)["committed_hash"]
        finally:
            await source.close()

    asyncio.run(scenario())


def test_p2p_startup_recovers_commit_after_finality_callback_crash(tmp_path):
    keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
    members = ValidatorSet(23, {name: key.public_key() for name, key in keys.items()}, 1)
    engine = BFTStateMachine("v0", keys["v0"], members, tmp_path / "restart-bft.db")
    participant, _ = generate_keypair()
    guardian, _ = generate_keypair()
    document = create_one_id("human", participant, [("guardian-a", guardian.public_key())], 1)
    command = {"operation": "identity.genesis", "document": document}
    replicas = {name: BFTStateMachine(name, key, members, tmp_path / f"restart-{name}.db")
                for name, key in keys.items()}
    queue = deque(("v0", msg) for msg in replicas["v0"].propose(0, command))
    while queue:
        sender, message = queue.popleft()
        for recipient, replica in replicas.items():
            if recipient != sender:
                queue.extend((recipient, out) for out in replica.receive(message))
    # Simulate a process that reached BFT finality but crashed before a P2P
    # finality callback existed and before its Registry was updated.
    recovered_registry = SQLiteRegistry(tmp_path / "recovered-registry.db")
    recovered_engine = replicas["v0"]
    P2PNode(keys["v0"], {}, recovered_registry, tmp_path / "recovered-p2p.db",
            consensus_engine=recovered_engine)
    assert recovered_registry.get_current(document["one_id"]) == document
