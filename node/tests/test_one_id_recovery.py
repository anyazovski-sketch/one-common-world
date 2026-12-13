from collections import deque
import copy

import pytest

from ocw_node.bft import BFTStateMachine
from ocw_node.commit_sync import CommitCertificateStore
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.distributed_one_id import SQLiteRegistry
from ocw_node.epoch_transition import (
    EpochTransitionStore, approve_transition, build_transition, transition_hash,
)
from ocw_node.one_id import create_one_id, rotate_controller_key
from ocw_node.one_id_recovery import OneIDHistoryRecovery, OneIDHistoryRecoveryError


def _keys(prefix):
    return {f"{prefix}{i}": generate_keypair()[0] for i in range(4)}


def _set(epoch, keys):
    return ValidatorSet(epoch, {name: key.public_key() for name, key in keys.items()}, 1)


def _engines(tmp_path, keys, members):
    return {
        name: BFTStateMachine(name, key, members, tmp_path / f"{name}-{members.epoch}.db")
        for name, key in keys.items()
    }


def _commit(tmp_path, engines, height, value):
    proposer = sorted(engines)[0]
    queue = deque((proposer, message) for message in engines[proposer].propose(height, value))
    while queue:
        sender, message = queue.popleft()
        for recipient, engine in engines.items():
            if recipient != sender:
                queue.extend((recipient, outgoing) for outgoing in engine.receive(message))
    archive = CommitCertificateStore(
        tmp_path / f"source-{engines[proposer].members.epoch}-{height}.sqlite",
        engines[proposer])
    return archive.build_local(height)


class _Peer:
    governance_store = None

    def __init__(self, packages, histories):
        self.packages = packages
        self.histories = histories
        self.tips = {epoch: len(items) - 1 for epoch, items in histories.items()}

    async def request(self, peer_id, host, port, message_type, payload):
        if message_type == "consensus.epoch.get":
            return {"anchored_transitions": self.packages}
        if message_type == "treasury.recovery.history.get":
            epoch = payload["epoch"]
            start = payload["start_height"]
            items = self.histories[epoch]
            tip = self.tips[epoch]
            return {"epoch": epoch, "start_height": start, "tip_height": tip,
                    "certificates": items[start:start + payload["limit"]]}
        raise AssertionError(message_type)


def _scenario(tmp_path):
    old_keys, new_keys = _keys("old"), _keys("new")
    old_set, new_set = _set(0, old_keys), _set(1, new_keys)
    old_engines = _engines(tmp_path, old_keys, old_set)
    controller, _ = generate_keypair()
    guardians = {f"guardian{i}": generate_keypair()[0] for i in range(3)}
    genesis = create_one_id(
        "ai_agent", controller,
        [(name, key.public_key()) for name, key in guardians.items()],
        recovery_threshold=2)
    genesis_command = {"operation": "identity.genesis", "document": genesis}
    genesis_certificate = _commit(tmp_path, old_engines, 0, genesis_command)

    transition = build_transition(
        old_set, {name: key.public_key() for name, key in new_keys.items()},
        1, activation_height=2)
    transition_certificate = approve_transition(transition, old_keys, new_keys)
    anchor = _commit(
        tmp_path, old_engines, 1,
        {"operation": "validator.epoch_transition",
         "transition_hash": transition_hash(transition)})

    replacement, _ = generate_keypair()
    updated = rotate_controller_key(genesis, controller, replacement)
    new_engines = _engines(tmp_path, new_keys, new_set)
    update_certificate = _commit(
        tmp_path, new_engines, 0,
        {"operation": "identity.transition", "document": updated})

    epoch_store = EpochTransitionStore(tmp_path / "local-epochs.sqlite", old_set)
    registry = SQLiteRegistry(tmp_path / "local-registry.sqlite")
    active_engine = new_engines["new0"]
    archive = CommitCertificateStore(tmp_path / "local-certificates.sqlite", active_engine, registry)
    peer = _Peer(
        [{"transition_certificate": transition_certificate,
          "commit_certificate": anchor, "governance_bundle": None}],
        {0: [genesis_certificate, anchor], 1: [update_certificate]})
    return peer, epoch_store, registry, archive, genesis, updated, anchor


def test_one_id_history_is_recovered_across_two_bft_epochs(tmp_path):
    import asyncio

    peer, epochs, registry, archive, genesis, updated, anchor = _scenario(tmp_path)
    recovery = OneIDHistoryRecovery(archive, epochs, registry)
    result = asyncio.run(recovery.synchronize_from_peer(
        peer, "pinned-peer", "127.0.0.1", 9000))

    assert result["status"] == "synchronized"
    assert result["active_epoch"] == 1
    assert result["historical_epochs_recovered"] == 1
    assert result["identity_commands_replayed"] == 2
    assert registry.get_current(genesis["one_id"]) == updated
    assert [item["revision"] for item in registry.history(genesis["one_id"])] == [1, 2]
    assert archive.epoch_tip_height(0) == 1
    assert archive.epoch_tip_height(1) == 0
    assert epochs.get_commit_anchor(1) == anchor


def test_one_id_history_rejects_tampered_old_epoch_anchor(tmp_path):
    import asyncio

    peer, epochs, registry, archive, genesis, updated, anchor = _scenario(tmp_path)
    peer.packages[0]["commit_certificate"] = dict(anchor)
    peer.packages[0]["commit_certificate"]["commit_qc"][0]["signature"] = "invalid-signature"
    recovery = OneIDHistoryRecovery(archive, epochs, registry)

    with pytest.raises(OneIDHistoryRecoveryError, match="failed closed|historical"):
        asyncio.run(recovery.synchronize_from_peer(
            peer, "pinned-peer", "127.0.0.1", 9000))
    assert registry.get_current(genesis["one_id"]) is None
    assert epochs.latest_set.epoch == 0


def test_one_id_history_rejects_forked_or_missing_epoch_history(tmp_path):
    import asyncio

    peer, epochs, registry, archive, genesis, updated, anchor = _scenario(tmp_path)
    peer.histories[0] = [peer.histories[0][0]]
    recovery = OneIDHistoryRecovery(archive, epochs, registry)

    with pytest.raises(OneIDHistoryRecoveryError, match="gap|incomplete|failed closed"):
        asyncio.run(recovery.synchronize_from_peer(
            peer, "pinned-peer", "127.0.0.1", 9000))
    assert registry.get_current(genesis["one_id"]) == genesis

class _MultiPeer:
    def __init__(self, peers):
        self.peers = peers

    async def request(self, peer_id, host, port, message_type, payload):
        return await self.peers[peer_id].request(
            peer_id, host, port, message_type, payload)


def test_one_id_history_requires_matching_peer_quorum(tmp_path):
    import asyncio

    peer, epochs, registry, archive, genesis, updated, anchor = _scenario(tmp_path)
    recovery = OneIDHistoryRecovery(archive, epochs, registry)
    sources = [(name, "127.0.0.1", 9000 + index)
               for index, name in enumerate(("peer-a", "peer-b", "peer-c"))]
    multi = _MultiPeer({
        "peer-a": copy.deepcopy(peer),
        "peer-b": copy.deepcopy(peer),
        "peer-c": copy.deepcopy(peer),
    })
    multi.peers["peer-c"].histories[0] = multi.peers["peer-c"].histories[0][:1]

    result = asyncio.run(recovery.synchronize_from_peers(
        multi, sources, quorum=2))
    assert result["history_quorum"] == 2
    assert registry.get_current(genesis["one_id"]) == updated


def test_one_id_history_fails_closed_without_matching_peer_quorum(tmp_path):
    import asyncio

    peer, epochs, registry, archive, genesis, updated, anchor = _scenario(tmp_path)
    recovery = OneIDHistoryRecovery(archive, epochs, registry)
    sources = [(name, "127.0.0.1", 9000 + index)
               for index, name in enumerate(("peer-a", "peer-b", "peer-c"))]
    multi = _MultiPeer({
        "peer-a": copy.deepcopy(peer),
        "peer-b": copy.deepcopy(peer),
        "peer-c": copy.deepcopy(peer),
    })
    multi.peers["peer-c"].histories[0] = multi.peers["peer-c"].histories[0][:1]

    with pytest.raises(OneIDHistoryRecoveryError, match="no matching certified"):
        asyncio.run(recovery.synchronize_from_peers(
            multi, sources, quorum=3))
    assert registry.get_current(genesis["one_id"]) is None
