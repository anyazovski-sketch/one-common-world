import asyncio

from ocw_node.agent_session_failover import AgentNodeEndpoint, AgentSessionFailoverClient
from ocw_node.agent_p2p_handshake import AgentHandshakeError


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
