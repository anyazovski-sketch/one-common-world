import asyncio
import base64
import rfc8785
from collections import deque

import pytest

from ocw_node.bft import BFTStateMachine
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.distributed_one_id import SQLiteRegistry
from ocw_node.one_id import create_one_id
from ocw_node.p2p import P2PNode
from ocw_node.state_checkpoint import CheckpointError, StateCheckpointManager


def _committed_cluster(tmp_path):
    keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
    members = ValidatorSet(31, {name: key.public_key() for name, key in keys.items()}, 1)
    engines = {name: BFTStateMachine(name, key, members, tmp_path / f"bft-{name}.db")
               for name, key in keys.items()}
    registries = {name: SQLiteRegistry(tmp_path / f"registry-{name}.db") for name in keys}
    nodes = {
        name: P2PNode(key, {}, registries[name], tmp_path / f"p2p-{name}.db",
                      consensus_engine=engines[name])
        for name, key in keys.items()
    }
    participant, _ = generate_keypair()
    guardian, _ = generate_keypair()
    document = create_one_id("human", participant, [("guardian-a", guardian.public_key())], 1)
    command = {"operation": "identity.genesis", "document": document}
    queue = deque(("v0", message) for message in engines["v0"].propose(0, command))
    while queue:
        sender, message = queue.popleft()
        for recipient, engine in engines.items():
            if recipient != sender:
                queue.extend((recipient, outgoing) for outgoing in engine.receive(message))
    return keys, members, engines, registries, nodes, document, participant



def _login_proof(document, controller_private, now):
    challenge = {
        "domain": "OCW-ONE-ID-LOGIN-V1",
        "one_id": document["one_id"],
        "nonce": "checkpoint-login-nonce-" + str(now) + "-012345",
        "issued_at": now,
        "expires_at": now + 120,
    }
    signature = base64.urlsafe_b64encode(
        controller_private.sign(b"OCW-ONE-ID-LOGIN-V1\n" + rfc8785.dumps(challenge))
    ).rstrip(b"=").decode("ascii")
    return challenge, signature


def test_quorum_checkpoint_snapshot_bootstrap_and_followup_sync(tmp_path):
    async def scenario():
        keys, members, engines, registries, nodes, document, controller_private = _committed_cluster(tmp_path)
        votes = [nodes[name].create_checkpoint_vote(0) for name in ("v0", "v1", "v2")]
        certificate = nodes["v0"].assemble_checkpoint_certificate(votes)
        nodes["v0"].export_checkpoint_package(certificate)

        target_registry = SQLiteRegistry(tmp_path / "empty-target-registry.db")
        target_engine = BFTStateMachine("v3", keys["v3"], members, tmp_path / "empty-target-bft.db")
        target = P2PNode(keys["v3"], {nodes["v0"].node_id: keys["v0"].public_key()},
                         target_registry, tmp_path / "empty-target-p2p.db",
                         consensus_engine=target_engine)
        source = nodes["v0"]
        source.trusted_peers[target.node_id] = keys["v3"].public_key()
        host, port = await source.start("127.0.0.1", 0)
        try:
            assert await target.synchronize_checkpoint_from_peer(
                source.node_id, host, port, epoch=31, height=0
            ) is True
            assert target_registry.get_current(document["one_id"]) == document
            assert target.certificate_store.next_missing_height() == 1
            assert target.checkpoint_manager.verify_certificate(certificate)

            # A later commit is transferred as an ordinary verified certificate
            # after the snapshot anchor, proving that bootstrap resumes the log.
            participant2, _ = generate_keypair()
            guardian2, _ = generate_keypair()
            document2 = create_one_id("ai_agent", participant2,
                                      [("guardian-b", guardian2.public_key())], 1)
            command2 = {"operation": "identity.genesis", "document": document2}
            queue = deque(("v0", message) for message in engines["v0"].propose(1, command2))
            while queue:
                sender, message = queue.popleft()
                for recipient, engine in engines.items():
                    if recipient != sender:
                        queue.extend((recipient, outgoing) for outgoing in engine.receive(message))
            assert await target.synchronize_from_peer(source.node_id, host, port) == 1
            assert target_registry.get_current(document2["one_id"]) == document2
            assert target.certificate_store.next_missing_height() == 2
        finally:
            await source.close()

    asyncio.run(scenario())


def test_checkpoint_rejects_tampered_snapshot_and_wrong_quorum(tmp_path):
    keys, members, engines, registries, nodes, document, controller_private = _committed_cluster(tmp_path)
    votes = [nodes[name].create_checkpoint_vote(0) for name in ("v0", "v1", "v2")]
    certificate = nodes["v0"].assemble_checkpoint_certificate(votes)
    package = nodes["v0"].export_checkpoint_package(certificate)

    tampered = {
        "certificate": package["certificate"],
        "snapshot": {**package["snapshot"], "tables": dict(package["snapshot"]["tables"])},
        "last_commit_certificate": package["last_commit_certificate"],
    }
    tampered["snapshot"]["tables"]["identities"][0][3] = '{"forged":true}'
    target_registry = SQLiteRegistry(tmp_path / "tamper-target-registry.db")
    target_engine = BFTStateMachine("v3", keys["v3"], members, tmp_path / "tamper-target-bft.db")
    target = P2PNode(keys["v3"], {}, target_registry, tmp_path / "tamper-target-p2p.db",
                     consensus_engine=target_engine)
    with pytest.raises(CheckpointError, match="Merkle root mismatch"):
        target.checkpoint_manager.import_package(tampered)

    bad = dict(certificate)
    bad["votes"] = votes[:2]
    with pytest.raises(CheckpointError, match="below quorum"):
        target.checkpoint_manager.verify_certificate(bad)


def test_checkpoint_vote_lock_prevents_signing_conflicting_root(tmp_path):
    keys, members, engines, registries, nodes, document, controller_private = _committed_cluster(tmp_path)
    manager = nodes["v0"].checkpoint_manager
    vote = manager.create_vote(0)
    # A second signature request at the same epoch/height can only return the
    # same durable vote; changing the underlying Registry root is not accepted.
    assert manager.create_vote(0) == vote
    with registries["v0"]._connect() as db:
        db.execute("INSERT INTO identities(one_id,revision,document_hash,document_json,status) VALUES(?,?,?,?,?)",
                   ("one:forged", 1, "0" * 64, "{}", "active"))
    with pytest.raises(CheckpointError, match="persistent checkpoint lock"):
        manager.create_vote(0)


def test_checkpoint_vote_refuses_registry_ledger_hash_mismatch(tmp_path):
    keys, members, engines, registries, nodes, document, controller_private = _committed_cluster(tmp_path)
    with registries["v0"]._connect() as db:
        db.execute("UPDATE consensus_applied SET value_hash=? WHERE epoch=? AND height=?",
                   ("0" * 64, members.epoch, 0))
    with pytest.raises(CheckpointError, match="ledger hash differs"):
        nodes["v0"].checkpoint_manager.create_vote(0)



def test_bft_commit_replicates_one_id_sessions_to_all_validator_nodes(tmp_path):
    import hashlib
    import time
    from ocw_node.bft import value_digest

    keys, members, engines, registries, nodes, document, controller_private = _committed_cluster(tmp_path)
    now = int(time.time())
    token_hash = hashlib.sha256(b"shared-session-token").hexdigest()
    challenge, controller_signature = _login_proof(document, controller_private, now)
    command = {
        "operation": "identity.session.create",
        "command_id": "cluster-session-create-command-0001",
        "one_id": document["one_id"],
        "token_hash": token_hash,
        "controller_public_key": document["controller"]["public_key"],
        "challenge": challenge,
        "controller_signature": controller_signature,
        "issued_at": now,
        "expires_at": now + 900,
    }
    queue = deque(("v0", message) for message in engines["v0"].propose(
        1, command))
    while queue:
        sender, message = queue.popleft()
        for recipient, engine in engines.items():
            if recipient != sender:
                queue.extend((recipient, outgoing) for outgoing in engine.receive(message))

    assert all(
        nodes[name].identity_session_registry.get_session(token_hash, now)
        == document["one_id"]
        for name in engines
    )
    assert all(nodes[name].certificate_store.export_range(1, 1)[0]["value"] == command
               for name in engines)



def test_checkpoint_bootstrap_restores_bft_one_id_sessions(tmp_path):
    import hashlib
    import time

    keys, members, engines, registries, nodes, document, controller_private = _committed_cluster(tmp_path)
    now = int(time.time())
    token_hash = hashlib.sha256(b"checkpointed-browser-session").hexdigest()
    challenge, controller_signature = _login_proof(document, controller_private, now)
    command = {
        "operation": "identity.session.create",
        "command_id": "checkpoint-session-create-command-0001",
        "one_id": document["one_id"],
        "token_hash": token_hash,
        "controller_public_key": document["controller"]["public_key"],
        "challenge": challenge,
        "controller_signature": controller_signature,
        "issued_at": now,
        "expires_at": now + 900,
    }
    queue = deque(("v0", message) for message in engines["v0"].propose(1, command))
    while queue:
        sender, message = queue.popleft()
        for recipient, engine in engines.items():
            if recipient != sender:
                queue.extend((recipient, outgoing) for outgoing in engine.receive(message))

    votes = [nodes[name].create_checkpoint_vote(1) for name in ("v0", "v1", "v2")]
    certificate = nodes["v0"].assemble_checkpoint_certificate(votes)
    package = nodes["v0"].export_checkpoint_package(certificate)

    target_registry = SQLiteRegistry(tmp_path / "session-checkpoint-target.sqlite")
    target_engine = BFTStateMachine("v3", keys["v3"], members, tmp_path / "session-checkpoint-bft.sqlite")
    target = P2PNode(keys["v3"], {}, target_registry,
                     tmp_path / "session-checkpoint-p2p.sqlite",
                     consensus_engine=target_engine)
    assert target.checkpoint_manager.import_package(package) is True
    assert target.identity_session_registry.get_session(token_hash, now) == document["one_id"]



def test_peer_sync_replays_bft_one_id_session_commands(tmp_path):
    async def scenario():
        import hashlib
        import time

        keys, members, engines, registries, nodes, document, controller_private = _committed_cluster(tmp_path)
        now = int(time.time())
        token_hash = hashlib.sha256(b"anti-entropy-browser-session").hexdigest()
        challenge, controller_signature = _login_proof(document, controller_private, now)
        command = {
            "operation": "identity.session.create",
            "command_id": "sync-session-create-command-000001",
            "one_id": document["one_id"],
            "token_hash": token_hash,
            "controller_public_key": document["controller"]["public_key"],
            "challenge": challenge,
            "controller_signature": controller_signature,
            "issued_at": now,
            "expires_at": now + 900,
        }
        queue = deque(("v0", message) for message in engines["v0"].propose(1, command))
        while queue:
            sender, message = queue.popleft()
            for recipient, engine in engines.items():
                if recipient != sender:
                    queue.extend((recipient, outgoing) for outgoing in engine.receive(message))

        source = nodes["v0"]
        target_registry = SQLiteRegistry(tmp_path / "session-sync-target.sqlite")
        target_engine = BFTStateMachine("v3", keys["v3"], members, tmp_path / "session-sync-bft.sqlite")
        target = P2PNode(
            keys["v3"], {source.node_id: keys["v0"].public_key()},
            target_registry, tmp_path / "session-sync-p2p.sqlite",
            consensus_engine=target_engine,
        )
        source.trusted_peers[target.node_id] = keys["v3"].public_key()
        host, port = await source.start("127.0.0.1", 0)
        try:
            assert await target.synchronize_from_peer(source.node_id, host, port) == 2
            assert target_registry.get_current(document["one_id"]) == document
            assert target.identity_session_registry.get_session(token_hash, now) == document["one_id"]
            assert target.certificate_store.next_missing_height() == 2
        finally:
            await source.close()
            await target.close()

    asyncio.run(scenario())
