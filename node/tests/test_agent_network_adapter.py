import asyncio
import hashlib

import pytest

from ocw_node.agent_network_adapter import AgentSessionNetworkAdapter, AgentNetworkAdapterError
from ocw_node.agent_reliable_delivery import AgentReliableMessageStore


class FakeClient:
    def __init__(self, session):
        self.session = session

    async def ping_or_recover(self):
        return None


class FakeSession:
    closed = False
    admission = {"one_id": "agent-1"}

    async def discover_nodes(self):
        return [{"advertisement": {"node_id": "node-a"}, "bft_tip": {"epoch": 1}}]

    async def import_messages(self, messages):
        self.received.extend(messages)
        return {"accepted": len(messages)}

    async def export_messages(self, stream_id, after_sequence=0, limit=100):
        return [item for item in self.exported
                if item["stream_id"] == stream_id and item["sequence"] > after_sequence][:limit]

    def __init__(self):
        self.received, self.exported = [], []


def make_message(one_id, stream, seq, body):
    import json
    payload = {"body": body}
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return {"one_id": one_id, "stream_id": stream, "sequence": seq,
            "idempotency_key": f"key-{seq}", "payload": payload, "payload_hash": digest}


def test_adapter_delivery_uses_admitted_session_and_acknowledges_exact_hash(tmp_path):
    store = AgentReliableMessageStore(tmp_path / "delivery.sqlite3")
    store.enqueue("agent-1", "chat", "out-1", {"body": "hello"})
    session = FakeSession()
    adapter = AgentSessionNetworkAdapter(one_id="agent-1", streams=["chat"],
                                          store=store, session_client=FakeClient(session))
    async def scenario():
        assert await adapter.delivery_cycle() == 1
        assert len(session.received) == 1
        assert store.pending("agent-1", "chat") == []
    asyncio.run(scenario())


def test_adapter_recovery_imports_ordered_stream_and_is_idempotent(tmp_path):
    store = AgentReliableMessageStore(tmp_path / "delivery.sqlite3")
    session = FakeSession()
    session.exported = [make_message("agent-1", "chat", 1, "hello")]
    adapter = AgentSessionNetworkAdapter(one_id="agent-1", streams=["chat"],
                                          store=store, session_client=FakeClient(session))
    async def scenario():
        assert await adapter.recovery_cycle() == 1
        assert await adapter.recovery_cycle() == 0
        inbox = store.inbox("agent-1", "chat")
        assert inbox[0]["sequence"] == 1
    asyncio.run(scenario())


def test_adapter_rejects_wrong_one_id_and_unadmitted_session(tmp_path):
    store = AgentReliableMessageStore(tmp_path / "delivery.sqlite3")
    session = FakeSession()
    session.admission = {"one_id": "other-agent"}
    adapter = AgentSessionNetworkAdapter(one_id="agent-1", streams=["chat"],
                                          store=store, session_client=type("C", (), {"session": session})())
    async def scenario():
        with pytest.raises(AgentNetworkAdapterError, match="another ONE ID"):
            await adapter.recovery_cycle()
    asyncio.run(scenario())


def test_adapter_discovery_is_observational_without_explicit_verifier(tmp_path):
    store = AgentReliableMessageStore(tmp_path / "delivery.sqlite3")
    session = FakeSession()
    adapter = AgentSessionNetworkAdapter(one_id="agent-1", streams=["chat"],
                                          store=store, session_client=type("C", (), {"session": session})())
    async def scenario():
        assert await adapter.refresh_discovery() == 0
        assert adapter.last_discovery_count == 0
    asyncio.run(scenario())

def test_device_history_requires_bft_identity_and_device_credential(tmp_path):
    store = AgentReliableMessageStore(tmp_path / "delivery.sqlite3")
    session = FakeSession()
    client = type("C", (), {"session": session})()
    with pytest.raises(AgentNetworkAdapterError, match="device-history"):
        AgentSessionNetworkAdapter(one_id="agent-1", streams=["device-history:phone"],
                                   store=store, session_client=client)
    adapter = AgentSessionNetworkAdapter(
        one_id="agent-1", streams=["device-history:phone"], store=store,
        session_client=client, identity_document={"one_id": "agent-1"},
        device_credential={"one_id": "agent-1", "device_id": "phone"})
    assert adapter.streams == ("device-history:phone",)
