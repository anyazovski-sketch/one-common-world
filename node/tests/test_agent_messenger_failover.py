from ocw_node.agent_reliable_delivery import AgentReliableMessageStore


def test_replicated_message_queue_can_take_over_after_primary_failure(tmp_path):
    recipient = "one:human:bob"
    stream = "direct:alice-bob-session"
    primary = AgentReliableMessageStore(tmp_path / "primary.sqlite3")
    standby = AgentReliableMessageStore(tmp_path / "standby.sqlite3")
    receiver = AgentReliableMessageStore(tmp_path / "receiver.sqlite3")

    first_payload = {
        "protocol": "ocw-agent-double-ratchet",
        "recipient_one_id": recipient,
        "session_id": "alice-bob-session",
        "n": 0,
        "ciphertext": "opaque-ciphertext-1",
    }
    second_payload = {
        "protocol": "ocw-agent-double-ratchet",
        "recipient_one_id": recipient,
        "session_id": "alice-bob-session",
        "n": 1,
        "ciphertext": "opaque-ciphertext-2",
    }
    first = primary.enqueue(recipient, stream, "message-1", first_payload)
    second = primary.enqueue(recipient, stream, "message-2", second_payload)
    assert (first["sequence"], second["sequence"]) == (1, 2)

    # The standby has independently persisted the encrypted queue before failover.
    replicated = primary.export_after(recipient, stream)
    assert standby.import_batch(replicated)["accepted"] == 2

    # Simulate the primary becoming unavailable: only the standby is used now.
    takeover = standby.promote_replica_to_outbox(recipient, stream)
    assert takeover == {"promoted": 2, "next_sequence": 3}
    pending = standby.pending(recipient, stream)
    assert [item["sequence"] for item in pending] == [1, 2]

    # The receiver durably stores each message before the sender may acknowledge it.
    for item in pending:
        receipt = receiver.receive(item)
        assert receipt["accepted"] is True
        assert standby.acknowledge(
            recipient, stream, item["sequence"], receipt["ack"]["payload_hash"]) is True

    assert standby.pending(recipient, stream) == []
    received = receiver.inbox(recipient, stream)
    assert [item["sequence"] for item in received] == [1, 2]
    assert [item["payload"] for item in received] == [first_payload, second_payload]

    # A replay after an uncertain network response is deduplicated by the receiver.
    replay = receiver.receive(pending[0])
    assert replay["accepted"] is True
    assert replay["duplicate"] is True
    assert len(receiver.inbox(recipient, stream)) == 2

    calls = []
    def effect(db, context):
        calls.append(context["sequence"])
        return {"stored": True, "sequence": context["sequence"]}

    assert receiver.process_message_once(recipient, stream, 1, effect)["duplicate"] is False
    assert receiver.process_message_once(recipient, stream, 1, effect)["duplicate"] is True
    assert calls == [1]


def test_replica_promotion_is_idempotent_and_preserves_sequence(tmp_path):
    recipient = "one:human:bob"
    stream = "direct:recovery"
    source = AgentReliableMessageStore(tmp_path / "source.sqlite3")
    replica = AgentReliableMessageStore(tmp_path / "replica.sqlite3")
    queued = source.enqueue(recipient, stream, "message-1", {"ciphertext": "opaque"})
    replica.import_batch(source.export_after(recipient, stream))

    assert replica.promote_replica_to_outbox(recipient, stream) == {
        "promoted": 1, "next_sequence": 2}
    assert replica.promote_replica_to_outbox(recipient, stream) == {
        "promoted": 0, "next_sequence": 2}
    assert replica.pending(recipient, stream)[0]["sequence"] == queued["sequence"]


def test_replica_promotion_rejects_conflicting_outbox_state(tmp_path):
    recipient = "one:human:bob"
    stream = "direct:conflict"
    source = AgentReliableMessageStore(tmp_path / "source-conflict.sqlite3")
    replica = AgentReliableMessageStore(tmp_path / "replica-conflict.sqlite3")
    source.enqueue(recipient, stream, "message-1", {"ciphertext": "original"})
    replica.import_batch(source.export_after(recipient, stream))
    replica.enqueue(recipient, stream, "message-1", {"ciphertext": "different"})
    try:
        replica.promote_replica_to_outbox(recipient, stream)
    except Exception as exc:
        assert "conflicts" in str(exc)
    else:
        raise AssertionError("conflicting replica state was promoted")
