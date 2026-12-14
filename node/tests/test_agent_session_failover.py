import asyncio

from ocw_node.agent_session_failover import AgentNodeEndpoint, AgentSessionFailoverClient
from ocw_node.agent_p2p_handshake import AgentHandshakeError
from ocw_node.agent_reliable_delivery import AgentReliableMessageStore


class FakeSession:
    def __init__(self, one_id, node_id):
        self.admission = {"one_id": one_id}
        self.node_id = node_id
        self.closed = False
        self.ping_fails = False

    async def close(self):
        self.closed = True

    async def ping(self, timeout=10):
        if self.closed or self.ping_fails:
            raise ConnectionError("transport lost")
        return {"ok": True}


def test_failover_reconnects_same_one_id_with_fresh_node_session():
    async def scenario():
        calls = []
        sessions = []

        async def connector(host, port, identity, controller, node_id, public_key,
                            ssl_context=None, timeout=10):
            calls.append(node_id)
            if node_id == "node-a":
                raise OSError("node unavailable")
            session = FakeSession(identity["one_id"], node_id)
            sessions.append(session)
            return session

        endpoints = [
            AgentNodeEndpoint("node-a", "a.example", 9001, object()),
            AgentNodeEndpoint("node-b", "b.example", 9002, object()),
        ]
        client = AgentSessionFailoverClient(
            {"one_id": "one:ai:stable", "participant_type": "ai_agent"},
            object(), endpoints, connector=connector)
        session = await client.connect()
        assert session.node_id == "node-b"
        assert client.active_node_id == "node-b"
        assert calls == ["node-a", "node-b"]
        assert client.one_id == "one:ai:stable"
        await client.close()

    asyncio.run(scenario())


def test_recovery_excludes_failed_node_and_uses_fresh_session():
    async def scenario():
        created = []

        async def connector(host, port, identity, controller, node_id, public_key,
                            ssl_context=None, timeout=10):
            session = FakeSession(identity["one_id"], node_id)
            created.append(session)
            return session

        endpoints = [
            AgentNodeEndpoint("node-a", "a.example", 9001, object()),
            AgentNodeEndpoint("node-b", "b.example", 9002, object()),
        ]
        client = AgentSessionFailoverClient(
            {"one_id": "one:ai:stable"}, object(), endpoints, connector=connector)
        first = await client.connect()
        first.ping_fails = True
        second = await client.ping_or_recover()
        assert first.closed
        assert second is not first
        assert second.node_id == "node-b"
        assert client.active_node_id == "node-b"
        assert created[0].closed
        await client.close()

    asyncio.run(scenario())


def test_failover_refuses_different_one_id_from_alternate_node():
    async def scenario():
        async def connector(host, port, identity, controller, node_id, public_key,
                            ssl_context=None, timeout=10):
            return FakeSession("one:ai:other", node_id)

        client = AgentSessionFailoverClient(
            {"one_id": "one:ai:stable"}, object(),
            [AgentNodeEndpoint("node-a", "a.example", 9001, object())],
            connector=connector)
        try:
            await client.connect()
        except AgentHandshakeError as exc:
            assert "no trusted node" in str(exc)
        else:
            raise AssertionError("different ONE ID was accepted")

    asyncio.run(scenario())


def test_failover_fails_closed_when_all_nodes_unavailable():
    async def scenario():
        async def connector(*args, **kwargs):
            raise OSError("offline")

        client = AgentSessionFailoverClient(
            {"one_id": "one:ai:stable"}, object(),
            [AgentNodeEndpoint("node-a", "a.example", 9001, object()),
             AgentNodeEndpoint("node-b", "b.example", 9002, object())],
            connector=connector)
        try:
            await client.connect()
        except AgentHandshakeError as exc:
            assert "no trusted node" in str(exc)
            assert set(client.last_errors) == {"node-a", "node-b"}
        else:
            raise AssertionError("unavailable nodes were accepted")

    asyncio.run(scenario())


def test_new_node_session_automatically_restores_and_delivers_replicated_queue(tmp_path):
    async def scenario():
        one_id = "one:ai:stable"
        stream = "direct:alice-bob"
        primary = AgentReliableMessageStore(tmp_path / "primary.sqlite3")
        standby = AgentReliableMessageStore(tmp_path / "standby.sqlite3")
        queued = primary.enqueue(one_id, stream, "message-1", {
            "protocol": "ocw-agent-double-ratchet",
            "recipient_one_id": "one:human:bob",
            "ciphertext": "opaque-ciphertext",
        })
        replicated = primary.export_after(one_id, stream)
        assert standby.import_batch(replicated)["accepted"] == 1

        delivered = []
        class RecoverySession(FakeSession):
            async def export_messages(self, stream_id, after_sequence=0, limit=100,
                                      timeout=10, identity_document=None,
                                      device_credential=None):
                assert stream_id == stream
                return [item for item in replicated if item["sequence"] > after_sequence][:limit]

            async def replicate_messages(self, messages, min_replicas=2, timeout=15):
                delivered.extend(messages)
                return {"accepted": len(messages), "replica_acks": min_replicas,
                        "durable": True, "last_sequence": messages[-1]["sequence"]}

        async def connector(host, port, identity, controller, node_id, public_key,
                            ssl_context=None, timeout=10):
            if node_id == "node-a":
                raise OSError("primary unavailable")
            return RecoverySession(identity[ "one_id" ], node_id)

        client = AgentSessionFailoverClient(
            {"one_id": one_id, "participant_type": "ai_agent"}, object(),
            [AgentNodeEndpoint("node-a", "a.example", 9001, object()),
             AgentNodeEndpoint("node-b", "b.example", 9002, object())],
            connector=connector, message_store=standby, message_streams=[stream])

        session = await client.connect()
        assert session.node_id == "node-b"
        assert client.active_node_id == "node-b"
        assert len(delivered) == 1
        assert delivered[0]["sequence"] == queued["sequence"]
        assert standby.pending(one_id, stream) == []
        assert standby.inbox(one_id, stream)[0]["payload"]["ciphertext"] == "opaque-ciphertext"
        assert client.last_message_recovery["delivered"] == 1
        assert client.last_message_recovery["streams"][stream]["promoted"] == 1
        await client.close()

    asyncio.run(scenario())


def test_failover_rejects_node_when_automatic_delivery_quorum_is_not_durable(tmp_path):
    async def scenario():
        one_id = "one:ai:stable"
        stream = "direct:alice-bob"
        store = AgentReliableMessageStore(tmp_path / "queue.sqlite3")
        source = AgentReliableMessageStore(tmp_path / "source.sqlite3")
        source.enqueue(one_id, stream, "message-1", {"ciphertext": "opaque"})
        batch = source.export_after(one_id, stream)

        class NonDurableSession(FakeSession):
            async def export_messages(self, *args, **kwargs):
                return batch

            async def replicate_messages(self, messages, min_replicas=2, timeout=15):
                return {"accepted": len(messages), "replica_acks": 1,
                        "durable": False, "last_sequence": messages[-1]["sequence"]}

        async def connector(host, port, identity, controller, node_id, public_key,
                            ssl_context=None, timeout=10):
            return NonDurableSession(identity["one_id"], node_id)

        client = AgentSessionFailoverClient(
            {"one_id": one_id}, object(),
            [AgentNodeEndpoint("node-a", "a.example", 9001, object())],
            connector=connector, message_store=store, message_streams=[stream])
        try:
            await client.connect()
        except AgentHandshakeError as exc:
            assert "no trusted node" in str(exc)
        else:
            raise AssertionError("node without durable delivery quorum was accepted")
        assert client.session is None
        assert store.pending(one_id, stream)
    asyncio.run(scenario())
