import sqlite3

import pytest

from ocw_node.agent_reliable_delivery import AgentDeliveryError, AgentReliableMessageStore


def test_outbox_is_durable_ordered_and_idempotent(tmp_path):
    path = tmp_path / "delivery.sqlite3"
    store = AgentReliableMessageStore(path)
    first = store.enqueue("one:ai:a", "chat:1", "m1", {"text": "hello"})
    duplicate = store.enqueue("one:ai:a", "chat:1", "m1", {"text": "hello"})
    second = store.enqueue("one:ai:a", "chat:1", "m2", {"text": "world"})
    assert first["sequence"] == duplicate["sequence"] == 1
    assert duplicate["duplicate"] is True
    assert second["sequence"] == 2
    reopened = AgentReliableMessageStore(path)
    assert [m["sequence"] for m in reopened.pending("one:ai:a", "chat:1")] == [1, 2]


def test_idempotency_key_cannot_be_reused_with_different_payload(tmp_path):
    store = AgentReliableMessageStore(tmp_path / "delivery.sqlite3")
    store.enqueue("one:ai:a", "chat:1", "same-key", {"text": "first"})
    with pytest.raises(AgentDeliveryError):
        store.enqueue("one:ai:a", "chat:1", "same-key", {"text": "changed"})


def test_receiver_enforces_order_and_deduplicates_retries(tmp_path):
    sender = AgentReliableMessageStore(tmp_path / "sender.sqlite3")
    receiver = AgentReliableMessageStore(tmp_path / "receiver.sqlite3")
    sender.enqueue("one:ai:a", "chat:1", "m1", {"text": "one"})
    sender.enqueue("one:ai:a", "chat:1", "m2", {"text": "two"})
    messages = sender.export_after("one:ai:a", "chat:1", 0)
    with pytest.raises(AgentDeliveryError, match="out-of-order"):
        receiver.receive(messages[1])
    ack1 = receiver.receive(messages[0])
    retry = receiver.receive(messages[0])
    assert ack1["ack"] == retry["ack"]
    assert retry["duplicate"] is True
    ack2 = receiver.receive(messages[1])
    assert ack2["sequence"] == 2
    assert [m["sequence"] for m in receiver.inbox("one:ai:a", "chat:1")] == [1, 2]


def test_sender_ack_requires_exact_message_hash(tmp_path):
    store = AgentReliableMessageStore(tmp_path / "delivery.sqlite3")
    item = store.enqueue("one:ai:a", "chat:1", "m1", {"text": "hello"})
    with pytest.raises(AgentDeliveryError):
        store.acknowledge("one:ai:a", "chat:1", 1, "wrong")
    assert store.acknowledge("one:ai:a", "chat:1", 1, item["payload_hash"])
    assert store.pending("one:ai:a", "chat:1") == []


def test_process_once_commits_effect_and_dedup_marker_atomically(tmp_path):
    store = AgentReliableMessageStore(tmp_path / "delivery.sqlite3")

    def effect(db, context):
        db.execute("""CREATE TABLE IF NOT EXISTS applied_effects(
            one_id TEXT NOT NULL, operation_id TEXT NOT NULL, amount INTEGER NOT NULL,
            PRIMARY KEY(one_id, operation_id))""")
        db.execute("INSERT INTO applied_effects VALUES(?,?,?)",
                   (context["one_id"], context["operation_id"], 7))
        return {"applied": True}

    first = store.process_once("one:ai:a", "op-1", effect)
    second = store.process_once("one:ai:a", "op-1", effect)
    assert first["duplicate"] is False
    assert second["duplicate"] is True
    with sqlite3.connect(store.path) as db:
        assert db.execute("SELECT COUNT(*) FROM applied_effects").fetchone()[0] == 1


def test_replication_import_rejects_hash_tampering(tmp_path):
    sender = AgentReliableMessageStore(tmp_path / "sender.sqlite3")
    receiver = AgentReliableMessageStore(tmp_path / "receiver.sqlite3")
    sender.enqueue("one:ai:a", "chat:1", "m1", {"text": "hello"})
    message = sender.export_after("one:ai:a", "chat:1")[0]
    message["payload"]["text"] = "tampered"
    with pytest.raises(AgentDeliveryError, match="hash mismatch"):
        receiver.receive(message)


def test_replication_batch_preserves_stream_order(tmp_path):
    sender = AgentReliableMessageStore(tmp_path / "sender.sqlite3")
    receiver = AgentReliableMessageStore(tmp_path / "receiver.sqlite3")
    for n in range(1, 4):
        sender.enqueue("one:ai:a", "chat:1", f"m{n}", {"n": n})
    result = receiver.import_batch(sender.export_after("one:ai:a", "chat:1"))
    assert result == {"accepted": 3, "last_sequence": 3}


def test_replicated_peer_can_relay_messages_after_origin_failure(tmp_path):
    origin = AgentReliableMessageStore(tmp_path / "origin.sqlite3")
    replica = AgentReliableMessageStore(tmp_path / "replica.sqlite3")
    recovering = AgentReliableMessageStore(tmp_path / "recovering.sqlite3")
    origin.enqueue("one:ai:a", "chat:1", "m1", {"text": "first"})
    origin.enqueue("one:ai:a", "chat:1", "m2", {"text": "second"})
    replica.import_batch(origin.export_after("one:ai:a", "chat:1"))
    # Origin is unavailable; a second node recovers from the durable replica.
    recovered = recovering.import_batch(replica.export_after("one:ai:a", "chat:1"))
    assert recovered["accepted"] == 2
    assert [item["sequence"] for item in recovering.inbox("one:ai:a", "chat:1")] == [1, 2]


def test_imported_stream_cannot_be_reordered_or_conflicted(tmp_path):
    first = AgentReliableMessageStore(tmp_path / "first.sqlite3")
    second = AgentReliableMessageStore(tmp_path / "second.sqlite3")
    first.enqueue("one:ai:a", "chat:1", "m1", {"n": 1})
    first.enqueue("one:ai:a", "chat:1", "m2", {"n": 2})
    batch = first.export_after("one:ai:a", "chat:1")
    second.receive(batch[0])
    conflicting = dict(batch[1])
    conflicting["idempotency_key"] = "m1"
    with pytest.raises(AgentDeliveryError):
        second.receive(conflicting)


def test_process_message_once_marks_inbox_and_effect_atomically(tmp_path):
    store = AgentReliableMessageStore(tmp_path / "delivery.sqlite3")
    sender = AgentReliableMessageStore(tmp_path / "sender.sqlite3")
    sender.enqueue("one:ai:a", "chat:1", "m1", {"amount": 5})
    store.receive(sender.export_after("one:ai:a", "chat:1")[0])

    def effect(db, context):
        db.execute("""CREATE TABLE IF NOT EXISTS applied_messages(
            one_id TEXT, sequence INTEGER, amount INTEGER,
            PRIMARY KEY(one_id, sequence))""")
        db.execute("INSERT INTO applied_messages VALUES(?,?,?)",
                   (context["one_id"], context["sequence"], context["payload"]["amount"]))
        return {"applied": True}

    first = store.process_message_once("one:ai:a", "chat:1", 1, effect)
    second = store.process_message_once("one:ai:a", "chat:1", 1, effect)
    assert first["duplicate"] is False
    assert second["duplicate"] is True
    assert store.inbox("one:ai:a", "chat:1")[0]["processed"] is True
    with sqlite3.connect(store.path) as db:
        assert db.execute("SELECT COUNT(*) FROM applied_messages").fetchone()[0] == 1


def test_pending_inbox_hides_only_messages_with_durable_processing_marker(tmp_path):
    store = AgentReliableMessageStore(tmp_path / "pending-inbox.sqlite3")
    sender = AgentReliableMessageStore(tmp_path / "pending-sender.sqlite3")
    sender.enqueue("one:human:a", "private-chat|a|b|session|node", "m1", {"ciphertext": "a"})
    sender.enqueue("one:human:a", "private-chat|a|b|session|node", "m2", {"ciphertext": "b"})
    store.import_batch(sender.export_after("one:human:a", "private-chat|a|b|session|node"))
    store.process_message_once(
        "one:human:a", "private-chat|a|b|session|node", 1,
        lambda db, context: {"decrypted_locally": True})
    pending = store.pending_inbox("one:human:a", "private-chat|a|b|session|node")
    assert [item["sequence"] for item in pending] == [2]
    assert pending[0]["payload"] == {"ciphertext": "b"}


def test_pending_stream_discovery_is_recipient_scoped_and_hides_processed_messages(tmp_path):
    store = AgentReliableMessageStore(tmp_path / "delivery.sqlite3")
    sender = AgentReliableMessageStore(tmp_path / "sender.sqlite3")
    stream_a = "private-chat|one:alice|one:bob|session-a|node-a"
    stream_b = "private-chat|one:carol|one:bob|session-b|node-b"
    sender.enqueue("one:bob", stream_a, "a1", {"kind": "x3dh_handshake"})
    sender.enqueue("one:bob", stream_b, "b1", {"kind": "x3dh_handshake"})
    store.import_batch(sender.export_after("one:bob", stream_a))
    store.import_batch(sender.export_after("one:bob", stream_b))
    assert {item["stream_id"] for item in store.pending_streams("one:bob")} == {stream_a, stream_b}
    store.process_message_once("one:bob", stream_a, 1, lambda db, ctx: {"ok": True})
    remaining = store.pending_streams("one:bob")
    assert len(remaining) == 1 and remaining[0]["stream_id"] == stream_b
    assert store.pending_streams("one:alice") == []
