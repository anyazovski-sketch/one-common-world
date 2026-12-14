from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from ocw_node.agent_messenger_runtime import AgentRatchetVault
from ocw_node.agent_prekey_store import AgentPrekeyDirectory
from ocw_node.agent_reliable_delivery import AgentReliableMessageStore
from ocw_node.agent_x3dh import (
    create_prekey_bundle, initiate_prekey_handshake, respond_prekey_handshake,
    initialize_double_ratchet,
)
from ocw_node.crypto import generate_keypair
from ocw_node.one_id import create_one_id


def participant(label):
    controller, _ = generate_keypair()
    guardians = [generate_keypair()[0] for _ in range(3)]
    identity = create_one_id("human", controller,
        [(f"{label}-guardian-{i}", key.public_key()) for i, key in enumerate(guardians)], 2)
    return identity, controller, X25519PrivateKey.generate()


def test_two_independent_nodes_x3dh_ratchet_delivery_ack_and_restart(tmp_path):
    alice, alice_sign, alice_ik = participant("alice")
    bob, bob_sign, bob_ik = participant("bob")
    bob_spk, bob_opk = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    bob_bundle = create_prekey_bundle(
        bob, bob_sign, bob_ik, bob_spk, {"bob-opk-1": bob_opk})

    # Separate persistent directories model two independently operated nodes.
    bob_prekeys = AgentPrekeyDirectory(tmp_path / "bob-prekeys.sqlite3")
    bob_prekeys.publish(bob_bundle, bob)
    transcript, alice_root, _ = initiate_prekey_handshake(
        alice, alice_sign, alice_ik, bob, bob_bundle, "alice-bob-session-1", "bob-opk-1")
    bob_root = respond_prekey_handshake(
        transcript, bob, bob_spk, bob_ik, {"bob-opk-1": bob_opk}, alice, bob_bundle)
    assert alice_root == bob_root

    alice_ratchet = initialize_double_ratchet(
        alice_root, "alice-bob-session-1", alice["one_id"], bob["one_id"],
        "initiator", alice_sign, bob_sign.public_key())
    bob_ratchet = initialize_double_ratchet(
        bob_root, "alice-bob-session-1", bob["one_id"], alice["one_id"],
        "responder", bob_sign, alice_sign.public_key())

    alice_vault = AgentRatchetVault(tmp_path / "alice-ratchets.sqlite3")
    bob_vault = AgentRatchetVault(tmp_path / "bob-ratchets.sqlite3")
    alice_outbox = AgentReliableMessageStore(tmp_path / "alice-delivery.sqlite3")
    bob_inbox = AgentReliableMessageStore(tmp_path / "bob-delivery.sqlite3")
    alice_pass = "alice device vault passphrase"
    bob_pass = "bob device vault passphrase"

    sent = alice_vault.send_and_persist(
        alice_ratchet, alice_pass, b"hello from Alice")
    envelope = sent["envelope"]
    local_outbox = alice_vault.pending_outbox("alice-bob-session-1")
    assert local_outbox[0]["message_id"] == sent["message_id"]
    queued = alice_outbox.enqueue(
        bob["one_id"], "direct:alice-bob-session-1", "msg-0001", envelope)
    delivery = {
        "one_id": bob["one_id"], "stream_id": "direct:alice-bob-session-1",
        "sequence": queued["sequence"], "idempotency_key": "msg-0001",
        "payload": envelope, "payload_hash": queued["payload_hash"],
    }
    receipt = bob_inbox.receive(delivery)
    assert receipt["accepted"] is True
    assert receipt["ack"]["payload_hash"] == queued["payload_hash"]
    assert alice_outbox.acknowledge(
        bob["one_id"], delivery["stream_id"], delivery["sequence"],
        receipt["ack"]["payload_hash"]) is True
    assert bob_vault.receive_and_persist(
        bob_ratchet, bob_pass, envelope) == b"hello from Alice"
    # Simulate crash after ratchet commit but before the inbox processed marker.
    assert bob_vault.receive_and_persist(
        bob_ratchet, bob_pass, envelope) is None
    processed = bob_inbox.process_message_once(
        bob["one_id"], delivery["stream_id"], delivery["sequence"],
        lambda db, context: {"decrypted": True})
    assert processed["duplicate"] is False
    assert alice_vault.acknowledge_outbox(
        "alice-bob-session-1", sent["message_id"],
        local_outbox[0]["envelope_hash"]) is True
    assert alice_vault.pending_outbox("alice-bob-session-1") == []

    # Simulate both processes restarting: only encrypted vault backups survive.
    alice_restored = alice_vault.restore(
        "alice-bob-session-1", alice_pass, alice_sign, bob_sign.public_key())
    bob_restored = bob_vault.restore(
        "alice-bob-session-1", bob_pass, bob_sign, alice_sign.public_key())
    reply_result = bob_vault.send_and_persist(
        bob_restored, bob_pass, b"hello back from Bob")
    reply = reply_result["envelope"]
    assert alice_vault.receive_and_persist(
        alice_restored, alice_pass, reply) == b"hello back from Bob"
    assert alice_vault.receive_and_persist(
        alice_restored, alice_pass, reply) is None
    assert alice_outbox.pending(
        bob["one_id"], "direct:alice-bob-session-1") == []
    assert bob_inbox.inbox(
        bob["one_id"], "direct:alice-bob-session-1")[0]["processed"] is True


def test_p2p_delivery_handler_between_two_independent_node_instances(tmp_path):
    import asyncio

    async def scenario():
    
        from types import SimpleNamespace
        from ocw_node.p2p import P2PNode
    
        bob, _, _ = participant("bob")
        sender = object.__new__(P2PNode)
        receiver = object.__new__(P2PNode)
        sender.agent_delivery = AgentReliableMessageStore(tmp_path / "sender.sqlite3")
        receiver.agent_delivery = AgentReliableMessageStore(tmp_path / "receiver.sqlite3")
        receiver.registry = SimpleNamespace(get_current=lambda one_id: bob if one_id == bob["one_id"] else None)
        sender.trusted_peers = {"bob-node": object()}
        sender._require_bootstrap_ready = lambda: None
        receiver._require_bootstrap_ready = lambda: None
    
        async def fresh():
            return {"fresh": True}
    
        receiver.require_fresh_bft_state = fresh
        envelope = {"protocol": "ocw-agent-double-ratchet",
                    "recipient_one_id": bob["one_id"], "session_id": "p2p-session",
                    "n": 0, "ciphertext": "opaque-ciphertext"}
        queued = sender.agent_delivery.enqueue(
            bob["one_id"], "direct:p2p-session", "p2p-message-1", envelope)
    
        async def route(peer_id, host, port, message_type, payload):
            assert peer_id == "bob-node"
            return await receiver._dispatch(message_type, payload)
    
        sender.request = route
        result = await sender.deliver_agent_messages_to_peer(
            "bob-node", "127.0.0.1", 9001, bob["one_id"], "direct:p2p-session")
        assert result["delivered"] == 1
        assert sender.agent_delivery.pending(
            bob["one_id"], "direct:p2p-session") == []
        received = receiver.agent_delivery.inbox(
            bob["one_id"], "direct:p2p-session")
        assert received[0]["sequence"] == queued["sequence"]
        assert received[0]["payload"] == envelope

    asyncio.run(scenario())


def test_two_independent_p2p_nodes_exchange_ciphertext_over_tcp(tmp_path):
    import asyncio
    from ocw_node.crypto import generate_keypair
    from ocw_node.distributed_one_id import SQLiteRegistry
    from ocw_node.p2p import P2PNode, node_id_for_key

    async def scenario():
        alice_node_key, _ = generate_keypair()
        bob_node_key, _ = generate_keypair()
        alice_node_id = node_id_for_key(alice_node_key.public_key())
        bob_node_id = node_id_for_key(bob_node_key.public_key())
        alice_identity, _, _ = participant("tcp-alice")
        bob_identity, _, _ = participant("tcp-bob")
        alice_registry = SQLiteRegistry(tmp_path / "tcp-alice-registry.sqlite3")
        bob_registry = SQLiteRegistry(tmp_path / "tcp-bob-registry.sqlite3")
        bob_registry.register_genesis(bob_identity)
        alice_node = P2PNode(
            alice_node_key, {bob_node_id: bob_node_key.public_key()},
            alice_registry, tmp_path / "tcp-alice-node.sqlite3")
        bob_node = P2PNode(
            bob_node_key, {alice_node_id: alice_node_key.public_key()},
            bob_registry, tmp_path / "tcp-bob-node.sqlite3")

        async def fresh():
            return {"fresh": True}

        bob_node.require_fresh_bft_state = fresh
        host, port = await bob_node.start("127.0.0.1", 0)
        try:
            envelope = {
                "protocol": "ocw-agent-double-ratchet",
                "recipient_one_id": bob_identity["one_id"],
                "sender_one_id": alice_identity["one_id"],
                "session_id": "tcp-session", "n": 0,
                "ciphertext": "only-ciphertext",
            }
            queued = alice_node.agent_delivery.enqueue(
                bob_identity["one_id"], "direct:tcp-session", "tcp-message-1", envelope)
            receipt = await alice_node.deliver_agent_messages_to_peer(
                bob_node_id, host, port, bob_identity["one_id"], "direct:tcp-session")
            assert receipt["delivered"] == 1
            assert alice_node.agent_delivery.pending(
                bob_identity["one_id"], "direct:tcp-session") == []
            inbox = bob_node.agent_delivery.inbox(
                bob_identity["one_id"], "direct:tcp-session")
            assert inbox[0]["sequence"] == queued["sequence"]
            assert inbox[0]["payload"] == envelope
        finally:
            await bob_node.close()

    asyncio.run(scenario())
