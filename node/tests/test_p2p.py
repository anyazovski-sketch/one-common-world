import asyncio

import pytest

from ocw_node.bft import BFTStateMachine
from ocw_node.consensus import ValidatorSet
from ocw_node.crypto import generate_keypair
from ocw_node.distributed_one_id import SQLiteRegistry
from ocw_node.one_id import create_one_id
from ocw_node.p2p import P2PError, P2PNode, create_envelope, node_id_for_key, verify_envelope


def test_signed_envelope_requires_pinned_peer_and_rejects_tampering():
    sender, _ = generate_keypair()
    receiver, _ = generate_keypair()
    sender_id = node_id_for_key(sender.public_key())
    envelope = create_envelope(sender, "ping", {"hello": "world"})
    assert verify_envelope(envelope, {sender_id: sender.public_key()})
    changed = dict(envelope)
    changed["payload"] = {"hello": "attacker"}
    with pytest.raises(P2PError, match="signature"):
        verify_envelope(changed, {sender_id: sender.public_key()})
    with pytest.raises(P2PError, match="not a pinned"):
        verify_envelope(envelope, {node_id_for_key(receiver.public_key()): receiver.public_key()})


def test_two_nodes_exchange_signed_ping(tmp_path):
    async def scenario():
        key_a, _ = generate_keypair()
        key_b, _ = generate_keypair()
        id_a, id_b = node_id_for_key(key_a.public_key()), node_id_for_key(key_b.public_key())
        registry_a = SQLiteRegistry(tmp_path / "a-registry.sqlite")
        registry_b = SQLiteRegistry(tmp_path / "b-registry.sqlite")
        node_a = P2PNode(key_a, {id_b: key_b.public_key()}, registry_a, tmp_path / "a-state.sqlite")
        node_b = P2PNode(key_b, {id_a: key_a.public_key()}, registry_b, tmp_path / "b-state.sqlite")
        host, port = await node_b.start("127.0.0.1", 0)
        try:
            result = await node_a.request(id_b, host, port, "ping", {})
            assert result["node_id"] == id_b
            assert result["protocol_version"] == "0.1.0"
        finally:
            await node_b.close()
    asyncio.run(scenario())


def test_identity_document_can_be_replicated_to_peer(tmp_path):
    async def scenario():
        key_a, _ = generate_keypair()
        key_b, _ = generate_keypair()
        id_a, id_b = node_id_for_key(key_a.public_key()), node_id_for_key(key_b.public_key())
        registry_a = SQLiteRegistry(tmp_path / "a-registry.sqlite")
        registry_b = SQLiteRegistry(tmp_path / "b-registry.sqlite")
        node_a = P2PNode(key_a, {id_b: key_b.public_key()}, registry_a, tmp_path / "a-state.sqlite")
        node_b = P2PNode(key_b, {id_a: key_a.public_key()}, registry_b, tmp_path / "b-state.sqlite")
        participant_key, _ = generate_keypair()
        guardian_key, _ = generate_keypair()
        document = create_one_id("human", participant_key, [("guardian-a", guardian_key.public_key())], 1)
        registry_a.register_genesis(document)
        host, port = await node_b.start("127.0.0.1", 0)
        try:
            result = await node_a.request(id_b, host, port, "identity.publish", {"document": document})
            assert result["accepted"] is True
            assert registry_b.get_current(document["one_id"]) == document
            fetched = await node_a.request(id_b, host, port, "identity.get", {"one_id": document["one_id"]})
            assert fetched["document"] == document
        finally:
            await node_b.close()
    asyncio.run(scenario())


def test_received_message_id_is_durably_replay_protected(tmp_path):
    key, _ = generate_keypair()
    registry = SQLiteRegistry(tmp_path / "registry.sqlite")
    node = P2PNode(key, {}, registry, tmp_path / "node-state.sqlite")

    async def scenario():
        await node._consume_message_id("peer-a", "unique-message-identifier-123")
        with pytest.raises(P2PError, match="replayed"):
            await node._consume_message_id("peer-a", "unique-message-identifier-123")
    asyncio.run(scenario())



def test_p2p_routes_proposals_to_bft_and_disables_direct_identity_publish(tmp_path):
    async def scenario():
        keys = {f"v{i}": generate_keypair()[0] for i in range(4)}
        members = ValidatorSet(9, {name: key.public_key() for name, key in keys.items()}, 1)
        engine = BFTStateMachine("v0", keys["v0"], members, tmp_path / "bft.sqlite")
        node = P2PNode(keys["v0"], {}, SQLiteRegistry(tmp_path / "registry.sqlite"),
                       tmp_path / "p2p.sqlite", consensus_engine=engine)
        result = await node._dispatch("consensus.propose", {
            "height": 1, "value": {"operation": "identity.genesis", "one_id": "one:test"}
        })
        assert result["accepted"] is True
        assert result["outbound_count"] == 2
        with pytest.raises(P2PError, match="direct identity.publish is disabled"):
            await node._dispatch("identity.publish", {"document": {"one_id": "one:test"}})
    asyncio.run(scenario())
