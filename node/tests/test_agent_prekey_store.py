from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from ocw_node.agent_prekey_store import AgentPrekeyDirectory, PrekeyStoreError
from ocw_node.agent_x3dh import (
    create_prekey_bundle, create_prekey_claim_request,
)
from ocw_node.crypto import generate_keypair
from ocw_node.one_id import create_one_id


def participant(label):
    controller, _ = generate_keypair()
    guardians = [generate_keypair()[0] for _ in range(3)]
    identity = create_one_id("human", controller,
        [(f"{label}-guardian-{i}", key.public_key()) for i, key in enumerate(guardians)], 2)
    return identity, controller, X25519PrivateKey.generate()


def test_prekey_directory_persists_public_bundle_and_claim_state(tmp_path):
    bob, bob_controller, bob_ik = participant("bob")
    opk = X25519PrivateKey.generate()
    bundle = create_prekey_bundle(bob, bob_controller, bob_ik,
                                  one_time_prekeys={"opk-a": opk})
    store = AgentPrekeyDirectory(tmp_path / "prekeys.sqlite3")
    assert store.publish(bundle, bob)["published"] is True
    assert store.get(bob["one_id"])["bundle"] == bundle
    claim = store.claim(bob["one_id"], 1, "opk-a", "claim-request-000001")
    assert claim["claimed"] is True
    reopened = AgentPrekeyDirectory(tmp_path / "prekeys.sqlite3")
    assert reopened.claim(bob["one_id"], 1, "opk-a",
                          "claim-request-000001")["duplicate"] is True
    with pytest.raises(PrekeyStoreError, match="already consumed"):
        reopened.claim(bob["one_id"], 1, "opk-a", "claim-request-000002")


def test_prekey_claim_is_atomic_under_concurrent_requests(tmp_path):
    bob, controller, ik = participant("bob")
    bundle = create_prekey_bundle(bob, controller, ik,
                                  one_time_prekeys={"opk-race": X25519PrivateKey.generate()})
    store = AgentPrekeyDirectory(tmp_path / "race.sqlite3")
    store.publish(bundle, bob)

    def claim(claim_id):
        try:
            return store.claim(bob["one_id"], 1, "opk-race", claim_id)["claimed"]
        except PrekeyStoreError:
            return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(claim, [f"claim-race-{i:08d}" for i in range(8)]))
    assert sum(results) == 1


def test_prekey_bundle_revision_and_claim_authorization(tmp_path):
    alice, alice_controller, _ = participant("alice")
    bob, bob_controller, bob_ik = participant("bob")
    bundle = create_prekey_bundle(bob, bob_controller, bob_ik,
        one_time_prekeys={"opk-1": X25519PrivateKey.generate()})
    store = AgentPrekeyDirectory(tmp_path / "claims.sqlite3")
    store.publish(bundle, bob)
    request = create_prekey_claim_request(
        alice, alice_controller, bob["one_id"], 1, "opk-1", "claim-unique-00001")
    assert request["requester_identity"] == alice
    assert len(request["request_signature"]) > 32
    conflicting = dict(bundle)
    conflicting["revision"] = 0
    with pytest.raises(PrekeyStoreError):
        store.publish(conflicting, bob)


def test_bft_checked_p2p_prekey_publish_get_and_signed_claim(tmp_path):
    import asyncio
    from types import SimpleNamespace
    from ocw_node.p2p import P2PError, P2PNode
    from ocw_node.agent_prekey_bft import BFTAgentPrekeyClaimRegistry
    from ocw_node.bft import value_digest

    alice, alice_controller, _ = participant("alice-p2p")
    bob, bob_controller, bob_ik = participant("bob-p2p")
    opk = X25519PrivateKey.generate()
    bundle = create_prekey_bundle(
        bob, bob_controller, bob_ik, one_time_prekeys={"p2p-opk": opk})
    node = object.__new__(P2PNode)
    node.agent_prekeys = AgentPrekeyDirectory(tmp_path / "p2p-prekeys.sqlite3")
    identities = {alice["one_id"]: alice, bob["one_id"]: bob}
    node.registry = SimpleNamespace(get_current=lambda one_id: identities.get(one_id))
    node.agent_prekey_claims = BFTAgentPrekeyClaimRegistry(
        tmp_path / "p2p-prekey-claims.sqlite3", node.registry)
    node._require_bootstrap_ready = lambda: None

    next_height = 0

    async def submit_claim(command):
        nonlocal next_height
        next_height += 1
        digest = value_digest(dict(command))
        node.agent_prekey_claims.apply_consensus_command(1, next_height, command, digest)
        return {"status": "finalized", "epoch": 1, "height": next_height, "value_hash": digest}

    node.submit_agent_prekey_claim = submit_claim

    async def fresh():
        return {"fresh": True}

    node.require_fresh_bft_state = fresh

    async def scenario():
        published = await node._dispatch("agent.prekey.publish", {
            "bundle": bundle, "identity_document": bob})
        assert published["published"] is True
        lookup = await node._dispatch("agent.prekey.get", {"one_id": bob["one_id"]})
        assert lookup["result"]["bundle"] == bundle
        request = create_prekey_claim_request(
            alice, alice_controller, bob["one_id"], 1,
            "p2p-opk", "p2p-claim-request-0001")
        claimed = await node._dispatch("agent.prekey.claim", request)
        assert claimed["claimed"] is True
        replay = await node._dispatch("agent.prekey.claim", request)
        assert replay["claimed"] is True
        assert replay["duplicate"] is True
        with pytest.raises(P2PError):
            retry = create_prekey_claim_request(
                alice, alice_controller, bob["one_id"], 1,
                "p2p-opk", "p2p-claim-request-0002")
            await node._dispatch("agent.prekey.claim", retry)

    asyncio.run(scenario())
