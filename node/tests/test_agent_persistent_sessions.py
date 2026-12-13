import asyncio

from ocw_node.agent_persistent_sessions import AgentSessionManager


class FakeWriter:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


def test_persistent_session_is_closed_after_bft_revocation():
    state = {"active": True, "revision": 7}

    async def authorize(one_id, expected_revision):
        assert one_id == "one:ai:test"
        if not state["active"]:
            raise ValueError("revoked")
        if expected_revision != state["revision"]:
            raise ValueError("revision changed")
        return {"authorized": True}

    async def scenario():
        manager = AgentSessionManager(authorize, lease_seconds=30, revalidation_interval=2)
        writer = FakeWriter()
        session_id = await manager.register("one:ai:test", 7, writer)
        assert manager.active_count == 1
        assert (await manager.revalidate_once())["active"] == 1
        state["active"] = False
        result = await manager.revalidate_once()
        assert result["closed"] == [session_id]
        assert writer.closed
        assert manager.active_count == 0
        await manager.close_all()

    asyncio.run(scenario())


def test_persistent_session_is_closed_when_credential_revision_changes():
    state = {"revision": 3}

    async def authorize(one_id, expected_revision):
        if state["revision"] != expected_revision:
            raise ValueError("revision changed")
        return {"authorized": True}

    async def scenario():
        manager = AgentSessionManager(authorize, lease_seconds=30, revalidation_interval=2)
        writer = FakeWriter()
        session_id = await manager.register("one:ai:test", 3, writer)
        state["revision"] = 4
        result = await manager.revalidate_once()
        assert result["closed"] == [session_id]
        assert writer.closed

    asyncio.run(scenario())


def test_persistent_session_lease_expiry_closes_transport():
    async def authorize(one_id, expected_revision):
        return {"authorized": True}

    async def scenario():
        manager = AgentSessionManager(authorize, lease_seconds=10, revalidation_interval=1)
        writer = FakeWriter()
        session_id = await manager.register("one:ai:test", None, writer)
        manager._sessions[session_id].last_seen -= 11
        result = await manager.revalidate_once()
        assert result["closed"] == [session_id]
        assert writer.closed

    asyncio.run(scenario())


def test_persistent_session_touch_requires_known_session():
    async def authorize(one_id, expected_revision):
        return {"authorized": True}

    async def scenario():
        manager = AgentSessionManager(authorize)
        try:
            await manager.touch("missing")
        except ValueError as exc:
            assert "unknown" in str(exc)
        else:
            raise AssertionError("unknown session was accepted")

    asyncio.run(scenario())
