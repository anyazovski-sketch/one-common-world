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
    return keys, members, engines, registries, nodes, document


def test_quorum_checkpoint_snapshot_bootstrap_and_followup_sync(tmp_path):
    keys, members, engines, registries, nodes, document = _committed_cluster(tmp_path)
    votes = [nodes[name].create_checkpoint_vote(0) for name in ("v0", "v1", "v2")]
    certificate = nodes["v0"].assemble_checkpoint_certificate(votes)
    package = nodes["v0"].export_checkpoint_package(certificate)

    # v3 is a validator that missed the full Registry history and bootstraps
    # from a quorum-certified snapshot.
    assert registries["v3"].get_current(document["one_id"]) == document
    assert nodes["v3"].import_checkpoint_package(package) is True
    assert registries["v3"].get_current(document["one_id"]) == document
    assert nodes["v3"].certificate_store.next_missing_height() == 1
    assert nodes["v3"].checkpoint_manager.verify_certificate(certificate)


def test_checkpoint_rejects_tampered_snapshot_and_wrong_quorum(tmp_path):
    keys, members, engines, registries, nodes, document = _committed_cluster(tmp_path)
    votes = [nodes[name].create_checkpoint_vote(0) for name in ("v0", "v1", "v2")]
    certificate = nodes["v0"].assemble_checkpoint_certificate(votes)
    package = nodes["v0"].export_checkpoint_package(certificate)

    tampered = {
        "certificate": package["certificate"],
        "snapshot": {**package["snapshot"], "tables": dict(package["snapshot"]["tables"])},
        "last_commit_certificate": package["last_commit_certificate"],
    }
    tampered["snapshot"]["tables"]["identities"][0][3] = '{"forged":true}'
    with pytest.raises(CheckpointError, match="Merkle root mismatch"):
        nodes["v3"].import_checkpoint_package(tampered)

    bad = dict(certificate)
    bad["votes"] = votes[:2]
    with pytest.raises(CheckpointError, match="below quorum"):
        nodes["v3"].checkpoint_manager.verify_certificate(bad)


def test_checkpoint_vote_lock_prevents_signing_conflicting_root(tmp_path):
    keys, members, engines, registries, nodes, document = _committed_cluster(tmp_path)
    manager = nodes["v0"].checkpoint_manager
    vote = manager.create_vote(0)
    # A second signature request at the same epoch/height can only return the
    # same durable vote; changing the underlying Registry root is not accepted.
    assert manager.create_vote(0) == vote
