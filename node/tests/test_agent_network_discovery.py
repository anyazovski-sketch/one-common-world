import asyncio

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ocw_node.agent_network_discovery import (
    AgentNetworkDiscovery, DiscoveryError, create_node_advertisement,
    verify_node_advertisement,
)
from ocw_node.agent_session_failover import AgentSessionFailoverClient, AgentNodeEndpoint
from ocw_node.p2p import node_id_for_key


NETWORK = "one-common-world-test"
GENESIS = "a" * 64


def node():
    key = Ed25519PrivateKey.generate()
    return key, node_id_for_key(key.public_key())


def record(key, node_id, host="127.0.0.1", port=9400, now=1000, height=10):
    ad = create_node_advertisement(key, host, port, NETWORK, GENESIS, issued_at=now)
    return {"advertisement": ad,
            "bft_tip": {"epoch": 0, "height": height, "value_hash": f"{height:064x}"}}


def test_signed_advertisement_requires_pinned_identity_network_and_freshness():
    key, node_id = node()
    ad = create_node_advertisement(key, "node.example", 9400, NETWORK, GENESIS, issued_at=1000)
    pins = {node_id: key.public_key()}
    assert verify_node_advertisement(ad, pins, NETWORK, GENESIS, now=1050)
    with pytest.raises(DiscoveryError, match="pinset"):
        verify_node_advertisement(ad, {}, NETWORK, GENESIS, now=1050)
    with pytest.raises(DiscoveryError, match="another OCW network"):
        verify_node_advertisement(ad, pins, "wrong-network", GENESIS, now=1050)
    with pytest.raises(DiscoveryError, match="not current"):
        verify_node_advertisement(ad, pins, NETWORK, GENESIS, now=1201)


def test_discovery_rejects_bad_bft_tip_and_stale_tip_rollback(tmp_path):
    key, node_id = node()
    item = record(key, node_id)
    discovery = AgentNetworkDiscovery(
        tmp_path / "discovery.sqlite3", {node_id: key.public_key()},
        NETWORK, GENESIS, lambda _node, tip: isinstance(tip.get("value_hash"), str) and len(tip["value_hash"]) == 64)
    accepted = discovery.accept(item["advertisement"], item["bft_tip"], now=1050)
    assert accepted["node_id"] == node_id
    with pytest.raises(DiscoveryError, match="BFT tip"):
        discovery.accept(item["advertisement"], {"epoch": 0, "height": 11, "value_hash": "bad"}, now=1050)
    older = {"epoch": 0, "height": 9, "value_hash": f"{9:064x}"}
    with pytest.raises(DiscoveryError, match="rollback"):
        discovery.accept(item["advertisement"], older, now=1050)
    equivocation = {"epoch": 0, "height": 10, "value_hash": "f" * 64}
    with pytest.raises(DiscoveryError, match="conflicting BFT certificates"):
        discovery.accept(item["advertisement"], equivocation, now=1050)


def test_seed_discovery_accepts_only_signed_pinned_records_and_ranks_by_bft_tip(tmp_path):
    key_a, id_a = node()
    key_b, id_b = node()
    a, b = record(key_a, id_a, "a.example", 9401, height=10), record(key_b, id_b, "b.example", 9402, height=12)
    discovery = AgentNetworkDiscovery(
        tmp_path / "seed-discovery.sqlite3",
        {id_a: key_a.public_key(), id_b: key_b.public_key()},
        NETWORK, GENESIS, lambda _node, tip: isinstance(tip.get("value_hash"), str)
        and tip.get("value_hash") == f"{tip.get('height', -1):064x}")
    async def request(peer_id, host, port, message_type, payload):
        assert message_type == "network.discovery.get"
        return {"nodes": [a, b, {"advertisement": dict(b["advertisement"], host="evil.example"), "bft_tip": b["bft_tip"]}]}
    async def scenario():
        found = await discovery.async_discover_from_seeds(
            [(id_a, "seed.example", 9400)], request, now=1050)
        assert [x["node_id"] for x in found] == [id_b, id_a]
        endpoints = await discovery.endpoint_candidates(now=1050)
        assert endpoints[0].node_id == id_b
        assert endpoints[0].public_key == key_b.public_key()
    asyncio.run(scenario())


def test_discovery_seed_failures_do_not_promote_untrusted_nodes(tmp_path):
    key, node_id = node()
    discovery = AgentNetworkDiscovery(
        tmp_path / "failed-seed.sqlite3", {node_id: key.public_key()},
        NETWORK, GENESIS, lambda _node, _tip: True)
    async def request(*args):
        raise OSError("seed offline")
    async def scenario():
        assert await discovery.async_discover_from_seeds(
            [(node_id, "seed.example", 9400)], request, now=1050) == []
    asyncio.run(scenario())


def test_failover_can_refresh_endpoints_from_pinned_discovery():
    key, node_id = node()
    calls = []
    class Session:
        admission = {"one_id": "one:ai:stable"}
        async def close(self): pass
    async def provider():
        return [AgentNodeEndpoint(node_id, "fresh.example", 9400, key.public_key())]
    async def connector(host, port, identity, controller, target, public_key, **kwargs):
        calls.append((host, target))
        return Session()
    async def scenario():
        client = AgentSessionFailoverClient(
            {"one_id": "one:ai:stable"}, object(), [], connector=connector,
            endpoint_provider=provider, trusted_node_keys={node_id: key.public_key()})
        session = await client.connect()
        assert session.admission["one_id"] == "one:ai:stable"
        assert calls == [("fresh.example", node_id)]
        await client.close()
    asyncio.run(scenario())
