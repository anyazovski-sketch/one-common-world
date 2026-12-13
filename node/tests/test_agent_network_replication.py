import asyncio

import pytest

from ocw_node.p2p import P2PError, P2PNode


class Inbox:
    def __init__(self):
        self.batches = []

    def import_batch(self, messages):
        self.batches.append(messages)
        return {"accepted": len(messages), "last_sequence": messages[-1]["sequence"]}


def make_node(acknowledgements):
    node = object.__new__(P2PNode)
    node.node_id = "node-local"
    node.trusted_peers = {"node-a": object(), "node-b": object(), "node-c": object()}
    node.consensus_peers = {"node-a": ("127.0.0.1", 9001),
                            "node-b": ("127.0.0.1", 9002),
                            "node-c": ("127.0.0.1", 9003)}
    node.agent_delivery = Inbox()
    node._require_bootstrap_ready = lambda: None
    async def request(peer_id, host, port, message_type, payload):
        assert message_type == "agent.delivery.import"
        assert payload["messages"][0]["one_id"] == "agent-1"
        return {"accepted": len(payload["messages"])} if peer_id in acknowledgements else {"accepted": 0}
    node.request = request
    return node


def test_agent_batch_replication_requires_two_distinct_trusted_peer_acks():
    node = make_node({"node-a", "node-c"})
    messages = [{"one_id": "agent-1", "stream_id": "chat", "sequence": 1}]
    async def scenario():
        result = await node.replicate_agent_batch_to_quorum("agent-1", messages, min_replicas=2)
        assert result["replica_acks"] == 2
        assert set(result["replicas"]) == {"node-a", "node-c"}
        assert result["durable"] is True
        assert node.agent_delivery.batches == [messages]
    asyncio.run(scenario())


def test_agent_batch_replication_fails_closed_and_keeps_local_copy():
    node = make_node({"node-a"})
    messages = [{"one_id": "agent-1", "stream_id": "chat", "sequence": 1}]
    async def scenario():
        with pytest.raises(P2PError, match="replica acknowledgements"):
            await node.replicate_agent_batch_to_quorum("agent-1", messages, min_replicas=2)
        assert node.agent_delivery.batches == [messages]
    asyncio.run(scenario())


def test_agent_batch_replication_rejects_untrusted_or_cross_identity_batch():
    node = make_node({"node-a", "node-b"})
    messages = [{"one_id": "another-agent", "stream_id": "chat", "sequence": 1}]
    async def scenario():
        with pytest.raises(P2PError, match="another ONE ID"):
            await node.replicate_agent_batch_to_quorum("agent-1", messages, min_replicas=2)
    asyncio.run(scenario())
