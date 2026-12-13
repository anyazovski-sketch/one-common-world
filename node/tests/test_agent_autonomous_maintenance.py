import asyncio

import pytest

from ocw_node.agent_autonomous_maintenance import (
    AgentAutonomousNetworkMaintenance, AgentMaintenanceError,
    AgentReliableDeliveryPump,
)
from ocw_node.agent_reliable_delivery import AgentReliableMessageStore


def test_delivery_pump_acks_only_after_matching_remote_durable_receipt(tmp_path):
    sender = AgentReliableMessageStore(tmp_path / "sender.sqlite3")
    receiver = AgentReliableMessageStore(tmp_path / "receiver.sqlite3")
    sender.enqueue("one:ai:test", "chat", "k1", {"text": "first"})
    sender.enqueue("one:ai:test", "chat", "k2", {"text": "second"})

    async def send(message):
        return receiver.receive(message)

    pump = AgentReliableDeliveryPump(sender, "one:ai:test", ["chat"], send)
    assert asyncio.run(pump.run_once()) == 2
    assert sender.pending("one:ai:test", "chat") == []
    assert [x["sequence"] for x in receiver.inbox("one:ai:test", "chat")] == [1, 2]


def test_delivery_pump_leaves_message_pending_on_missing_or_wrong_ack(tmp_path):
    sender = AgentReliableMessageStore(tmp_path / "sender.sqlite3")
    sender.enqueue("one:ai:test", "chat", "k1", {"text": "must not lose"})
    async def wrong_ack(_message):
        return {"ack": {"sequence": 1, "payload_hash": "0" * 64}}
    pump = AgentReliableDeliveryPump(sender, "one:ai:test", ["chat"], wrong_ack)
    with pytest.raises(AgentMaintenanceError, match="does not match"):
        asyncio.run(pump.run_once())
    assert len(sender.pending("one:ai:test", "chat")) == 1


def test_background_maintenance_runs_workers_retries_and_stops_cleanly():
    calls = {"discovery": 0, "session": 0, "delivery": 0, "recovery": 0}
    class Session:
        async def ping_or_recover(self):
            calls["session"] += 1
    async def discovery():
        calls["discovery"] += 1
        if calls["discovery"] == 1:
            raise OSError("temporary seed outage")
    async def delivery():
        calls["delivery"] += 1
    async def recovery():
        calls["recovery"] += 1

    async def scenario():
        worker = AgentAutonomousNetworkMaintenance(
            Session(), discovery_refresh=discovery, delivery_cycle=delivery,
            recovery_cycle=recovery, discovery_interval=0.01,
            session_interval=0.01, delivery_interval=0.01, recovery_interval=0.01,
            retry_base=0.005, retry_max=0.02, max_attempts_per_cycle=2)
        task = worker.start()
        await asyncio.sleep(0.09)
        await worker.stop()
        assert task.done()
        status = worker.status()
        assert all(status[name].runs >= 1 for name in ("discovery", "session", "delivery", "recovery"))
        assert status["discovery"].failures >= 1
        assert calls["session"] >= 1
    asyncio.run(scenario())


def test_maintenance_validates_bounds_and_duplicate_start():
    class Session:
        async def ping_or_recover(self):
            return None
    with pytest.raises(AgentMaintenanceError, match="positive"):
        AgentAutonomousNetworkMaintenance(Session(), session_interval=0)
    async def scenario():
        worker = AgentAutonomousNetworkMaintenance(Session(), session_interval=0.01)
        task = worker.start()
        with pytest.raises(AgentMaintenanceError, match="already running"):
            worker.start()
        await worker.stop()
        assert task.done()
    asyncio.run(scenario())
