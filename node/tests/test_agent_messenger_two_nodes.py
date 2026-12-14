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

    envelope = alice_vault.send_and_persist(
        alice_ratchet, alice_pass, b"hello from Alice")["envelope"]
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
    processed = bob_inbox.process_message_once(
        bob["one_id"], delivery["stream_id"], delivery["sequence"],
        lambda db, context: {"decrypted": True})
    assert processed["duplicate"] is False

    # Simulate both processes restarting: only encrypted vault backups survive.
    alice_restored = alice_vault.restore(
        "alice-bob-session-1", alice_pass, alice_sign, bob_sign.public_key())
    bob_restored = bob_vault.restore(
        "alice-bob-session-1", bob_pass, bob_sign, alice_sign.public_key())
    reply = bob_vault.send_and_persist(
        bob_restored, bob_pass, b"hello back from Bob")["envelope"]
    assert alice_vault.receive_and_persist(
        alice_restored, alice_pass, reply) == b"hello back from Bob"
    assert alice_outbox.pending(
        bob["one_id"], "direct:alice-bob-session-1") == []
    assert bob_inbox.inbox(
        bob["one_id"], "direct:alice-bob-session-1")[0]["processed"] is True
