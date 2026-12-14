from types import SimpleNamespace
from concurrent.futures import ThreadPoolExecutor
import base64
import secrets

import pytest
import rfc8785
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from ocw_node.agent_prekey_bft import BFTAgentPrekeyClaimRegistry, BFTPrekeyClaimError
from ocw_node.agent_x3dh import BUNDLE_DOMAIN, create_prekey_bundle, create_prekey_claim_request
from ocw_node.bft import value_digest
from ocw_node.crypto import generate_keypair
from ocw_node.one_id import create_one_id


def participant(label):
    controller, _ = generate_keypair()
    guardians = [generate_keypair()[0] for _ in range(3)]
    identity = create_one_id(
        "human", controller,
        [(f"{label}-guardian-{i}", key.public_key()) for i, key in enumerate(guardians)], 2)
    return identity, controller


def build_command(alice, alice_key, bob, bob_key, claim_id, command_id, bundle=None):
    if bundle is None:
        bundle = create_prekey_bundle(
            bob, bob_key, X25519PrivateKey.generate(),
            one_time_prekeys={"opk-shared": X25519PrivateKey.generate()})
    request = create_prekey_claim_request(
        alice, alice_key, bob["one_id"], 1, "opk-shared", claim_id)
    return {
        "operation": "agent.prekey.claim",
        "command_id": command_id,
        "bundle": bundle,
        "identity_document": bob,
        "requester_identity": alice,
        "revision": 1,
        "key_id": "opk-shared",
        "claim_id": claim_id,
        "request_signature": request["request_signature"],
    }


def publish_bundle(registry, identity, bundle, epoch=3, height=43, command=None):
    if command is None:
        command = {
            "operation": "agent.prekey.publish",
            "command_id": "publish-" + secrets.token_urlsafe(24),
            "bundle": bundle,
            "identity_document": identity,
        }
    digest = value_digest(command)
    assert registry.validate_consensus_command(epoch, height, command, digest)
    assert registry.apply_consensus_command(epoch, height, command, digest)
    return command


def test_bft_prekey_claim_is_replicated_and_rejects_conflicting_claims(tmp_path):
    alice, alice_key = participant("alice")
    bob, bob_key = participant("bob")
    identities = {alice["one_id"]: alice, bob["one_id"]: bob}
    identity_registry = SimpleNamespace(get_current=lambda one_id: identities.get(one_id))
    replica_a = BFTAgentPrekeyClaimRegistry(tmp_path / "validator-a.sqlite3", identity_registry)
    replica_b = BFTAgentPrekeyClaimRegistry(tmp_path / "validator-b.sqlite3", identity_registry)
    command = build_command(alice, alice_key, bob, bob_key,
                            "claim-idempotent-000001", "command-idempotent-000001")
    publication = publish_bundle(replica_a, bob, command["bundle"], height=43)
    publish_bundle(replica_b, bob, command["bundle"], height=43, command=publication)
    assert replica_a.get_published_bundle(bob["one_id"]) == replica_b.get_published_bundle(bob["one_id"])
    digest = value_digest(command)

    assert replica_a.validate_consensus_command(3, 44, command, digest)
    assert replica_b.validate_consensus_command(3, 44, command, digest)
    assert replica_a.apply_consensus_command(3, 44, command, digest)
    assert replica_b.apply_consensus_command(3, 44, command, digest)
    assert replica_a.get_claim(bob["one_id"], 1, "opk-shared") == replica_b.get_claim(
        bob["one_id"], 1, "opk-shared")
    assert replica_a.claimed_ids(bob["one_id"], 1) == {"opk-shared"}
    assert replica_b.claimed_ids(bob["one_id"], 1) == {"opk-shared"}

    restarted = BFTAgentPrekeyClaimRegistry(tmp_path / "validator-restarted.sqlite3",
                                             identity_registry)
    assert restarted.apply_consensus_command(3, 43, publication, value_digest(publication))
    assert restarted.apply_consensus_command(3, 44, command, digest)
    assert restarted.get_published_bundle(bob["one_id"]) == replica_a.get_published_bundle(bob["one_id"])
    assert restarted.claimed_ids(bob["one_id"], 1) == {"opk-shared"}

    conflicting = build_command(alice, alice_key, bob, bob_key,
                                 "claim-conflict-000002", "command-conflict-000002",
                                 bundle=command["bundle"])
    with pytest.raises(BFTPrekeyClaimError, match="already consumed"):
        replica_a.validate_consensus_command(3, 45, conflicting, value_digest(conflicting))
    with pytest.raises(BFTPrekeyClaimError, match="already consumed"):
        replica_b.validate_consensus_command(3, 45, conflicting, value_digest(conflicting))


def test_same_claim_id_can_be_replayed_without_consuming_another_key(tmp_path):
    alice, alice_key = participant("alice-retry")
    bob, bob_key = participant("bob-retry")
    identities = {alice["one_id"]: alice, bob["one_id"]: bob}
    registry = BFTAgentPrekeyClaimRegistry(
        tmp_path / "validator.sqlite3",
        SimpleNamespace(get_current=lambda one_id: identities.get(one_id)))
    first = build_command(alice, alice_key, bob, bob_key,
                          "claim-repeat-000001", "command-repeat-000001")
    publish_bundle(registry, bob, first["bundle"], epoch=1, height=9)
    registry.apply_consensus_command(1, 10, first, value_digest(first))
    retry = dict(first)
    retry["command_id"] = "command-repeat-000002"
    digest = value_digest(retry)
    assert registry.validate_consensus_command(1, 11, retry, digest)
    assert registry.apply_consensus_command(1, 11, retry, digest) is False
    assert registry.command_result("command-repeat-000002") == "duplicate"
    assert registry.claimed_ids(bob["one_id"], 1) == {"opk-shared"}

def test_legacy_bundle_without_bft_cutover_marker_is_rejected(tmp_path):
    alice, alice_key = participant("alice-legacy")
    bob, bob_key = participant("bob-legacy")
    command = build_command(alice, alice_key, bob, bob_key,
                            "claim-legacy-000001", "command-legacy-000001")
    legacy = dict(command["bundle"])
    unsigned = {key: value for key, value in legacy.items() if key != "bundle_signature"}
    unsigned.pop("claim_protocol")
    legacy["bundle_signature"] = base64.urlsafe_b64encode(
        bob_key.sign(BUNDLE_DOMAIN + rfc8785.dumps(unsigned))
    ).rstrip(b"=").decode("ascii")
    command["bundle"] = legacy
    identities = {alice["one_id"]: alice, bob["one_id"]: bob}
    registry = BFTAgentPrekeyClaimRegistry(
        tmp_path / "legacy.sqlite3",
        SimpleNamespace(get_current=lambda one_id: identities.get(one_id)))
    with pytest.raises(BFTPrekeyClaimError, match="predates the BFT claim cutover"):
        registry.validate_consensus_command(1, 5, command, value_digest(command))

def test_bft_claim_projection_rejects_racing_conflicting_claims(tmp_path):
    alice, alice_key = participant("alice-race")
    bob, bob_key = participant("bob-race")
    first = build_command(alice, alice_key, bob, bob_key,
                          "claim-race-00000001", "command-race-00000001")
    second = build_command(alice, alice_key, bob, bob_key,
                           "claim-race-00000002", "command-race-00000002",
                           bundle=first["bundle"])
    identities = {alice["one_id"]: alice, bob["one_id"]: bob}
    registry = BFTAgentPrekeyClaimRegistry(
        tmp_path / "racing.sqlite3",
        SimpleNamespace(get_current=lambda one_id: identities.get(one_id)))
    publish_bundle(registry, bob, first["bundle"], epoch=2, height=19)

    def apply(item, height):
        try:
            return registry.apply_consensus_command(2, height, item, value_digest(item))
        except BFTPrekeyClaimError:
            return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda pair: apply(*pair), [(first, 20), (second, 21)]))
    assert sum(results) == 1
    assert registry.claimed_ids(bob["one_id"], 1) == {"opk-shared"}
