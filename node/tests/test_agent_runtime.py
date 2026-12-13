import asyncio
import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ocw_node.agent_runtime import AgentRuntime, AgentRuntimeError
from ocw_node.agent_session_failover import AgentSessionFailoverClient
from ocw_node.agent_reliable_delivery import AgentReliableMessageStore
from ocw_node.one_id import create_one_id


def make_identity():
    controller = Ed25519PrivateKey.generate()
    guardian = Ed25519PrivateKey.generate()
    identity = create_one_id("ai_agent", controller, [("guardian-1", guardian.public_key())], 1)
    return identity, controller


class FakeFailover(AgentSessionFailoverClient):
    def __init__(self, identity, controller):
        super().__init__(identity, controller, [], endpoint_provider=self.endpoints_now,
                         trusted_node_keys={"pinned": Ed25519PrivateKey.generate().public_key()})
        self.pings = 0
        self.closed = False

    async def endpoints_now(self):
        return []

    async def ping_or_recover(self):
        self.pings += 1

    async def close(self):
        self.closed = True


def test_runtime_requires_ai_identity_and_matching_controller(tmp_path):
    identity, controller = make_identity()
    failover = FakeFailover(identity, controller)
    with pytest.raises(AgentRuntimeError, match="controller private key"):
        AgentRuntime(identity_document=identity, controller_key=Ed25519PrivateKey.generate(),
                     failover_client=failover, state_directory=tmp_path / "wrong",
                     streams=["chat"])
    human_controller = Ed25519PrivateKey.generate()
    from ocw_node.one_id import create_one_id
    guardian = Ed25519PrivateKey.generate()
    human = create_one_id("human", human_controller, [("guardian-1", guardian.public_key())], 1)
    human_failover = FakeFailover(human, human_controller)
    with pytest.raises(AgentRuntimeError, match="AI-agent"):
        AgentRuntime(identity_document=human, controller_key=human_controller,
                     failover_client=human_failover, state_directory=tmp_path / "human",
                     streams=["chat"])


def test_runtime_owns_lifecycle_and_background_session_worker(tmp_path):
    identity, controller = make_identity()
    failover = FakeFailover(identity, controller)
    async def scenario():
        runtime = AgentRuntime(identity_document=identity, controller_key=controller,
                               failover_client=failover, state_directory=tmp_path / "runtime",
                               streams=["chat"])
        await runtime.start()
        await asyncio.sleep(0.03)
        status = runtime.status()
        assert status["running"] is True
        assert status["one_id"] == identity["one_id"]
        assert failover.pings >= 1
        await runtime.stop()
        assert runtime.status()["running"] is False
        assert failover.closed is True
    asyncio.run(scenario())


def test_runtime_processes_inbox_effect_and_preserves_idempotency(tmp_path):
    identity, controller = make_identity()
    failover = FakeFailover(identity, controller)
    effects = []
    def effect(db, envelope):
        db.execute("CREATE TABLE IF NOT EXISTS agent_effects (operation_id TEXT PRIMARY KEY, body TEXT)")
        db.execute("INSERT INTO agent_effects VALUES (?,?)",
                   (envelope["operation_id"], envelope["payload"]["body"]))
        effects.append(envelope["operation_id"])
        return {"stored": True}
    async def scenario():
        runtime = AgentRuntime(identity_document=identity, controller_key=controller,
                               failover_client=failover, state_directory=tmp_path / "runtime",
                               streams=["chat"], message_effect=effect, inbox_poll_interval=0.01)
        runtime.delivery_store.receive({
            "one_id": identity["one_id"], "stream_id": "chat", "sequence": 1,
            "idempotency_key": "message-1", "payload": {"body": "hello"},
            "payload_hash": hashlib.sha256(b'{"body":"hello"}').hexdigest()
        })
        await runtime.start()
        await asyncio.sleep(0.05)
        inbox = runtime.delivery_store.inbox(identity["one_id"], "chat")
        assert inbox[0]["processed"] is True
        assert effects == ["chat:1"]
        assert runtime.status()["processed_messages"] == 1
        await runtime.stop()
    asyncio.run(scenario())


def test_runtime_enqueue_is_bound_to_own_one_id_and_enabled_stream(tmp_path):
    identity, controller = make_identity()
    failover = FakeFailover(identity, controller)
    runtime = AgentRuntime(identity_document=identity, controller_key=controller,
                           failover_client=failover, state_directory=tmp_path / "runtime",
                           streams=["chat"])
    result = runtime.enqueue("chat", "outgoing-1", {"body": "hello"})
    assert result["sequence"] == 1
    with pytest.raises(AgentRuntimeError, match="not enabled"):
        runtime.enqueue("other", "outgoing-2", {"body": "no"})
